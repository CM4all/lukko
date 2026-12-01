// SPDX-License-Identifier: BSD-2-Clause
// Copyright CM4all GmbH
// author: Max Kellermann <max.kellermann@ionos.com>

#include "SessionChannel.hxx"
#include "Connection.hxx"
#include "Listener.hxx"
#include "AgentForward.hxx"
#include "DebugMode.hxx"
#include "spawn/Interface.hxx"
#include "spawn/Mount.hxx"
#include "spawn/Prepared.hxx"
#include "spawn/ProcessHandle.hxx"
#include "spawn/CoEnqueue.hxx"
#include "spawn/CoWaitSpawnCompletion.hxx"
#include "ssh/Deserializer.hxx"
#include "ssh/TerminalMode.hxx"
#include "lib/fmt/ExceptionFormatter.hxx"
#include "co/Task.hxx"
#include "system/Error.hxx"
#include "net/ToString.hxx"
#include "io/FdHolder.hxx"
#include "io/Pipe.hxx"
#include "util/SpanCast.hxx"
#include "util/StringAPI.hxx"
#include "util/StringCompare.hxx"
#include "util/StringSplit.hxx"
#include "AllocatorPtr.hxx"

#ifdef ENABLE_TRANSLATION
#include "translation/ExecuteOptions.hxx"
#include "io/Open.hxx" // for OpenPath()
#include <algorithm> // for std::any_of()
#include <forward_list>
#endif // ENABLE_TRANSLATION

#include <fmt/core.h>

#include <tuple> // for std::tie()

#include <fcntl.h>
#include <pty.h> // for openpty()
#include <signal.h>
#include <sys/stat.h> // for chmod()
#include <sys/wait.h> // for WCOREDUMP()
#include <unistd.h>
#include <utmp.h> // for login_tty()

using std::string_view_literals::operator""sv;

SessionChannel::SessionChannel(SSH::ChannelSupport &_parent,
			       SSH::ChannelInit init) noexcept
	:SSH::BufferedChannel(_parent, init, RECEIVE_WINDOW),
	 logger(static_cast<Connection &>(GetConnection()).GetLogger()),
	 stdin_pipe(GetConnection().GetEventLoop(), BIND_THIS_METHOD(OnStdinReady)),
	 stdout_pipe(stdin_pipe.GetEventLoop(), BIND_THIS_METHOD(OnStdoutReady)),
	 stderr_pipe(stdin_pipe.GetEventLoop(), BIND_THIS_METHOD(OnStderrReady)),
	 tty(stdin_pipe.GetEventLoop(), BIND_THIS_METHOD(OnTtyReady))
{
}

SessionChannel::~SessionChannel() noexcept
{
	stdin_pipe.Close();
	stdout_pipe.Close();
	stderr_pipe.Close();
	CloseTty();
}

inline PerUserData &
SessionChannel::GetPerUserData() noexcept
{
	auto &c = static_cast<Connection &>(GetConnection());
	return c.GetPerUserData();
}

inline void
SessionChannel::CloseTty() noexcept
{
	if (!tty.IsDefined())
		return;

	auto &pu = GetPerUserData();
	assert(pu.n_ptys > 0);
	--pu.n_ptys;
	tty.Close();
}

void
SessionChannel::CloseIfInactive() noexcept
{
	if (!IsActive())
		Close();
}

/**
 * Creates a pipe that contains the given string and returns the read
 * side.
 */
static UniqueFileDescriptor
MakeStringPipe(std::string_view s)
{
	auto [r, w] = CreatePipe();
	(void)w.Write(AsBytes(s));
	return std::move(r);
}

void
SessionChannel::SetStderrString(std::string_view s)
{
	child = {};
	slave_tty.Close();
	stdin_pipe.Close();
	stdout_pipe.Close();
	stderr_pipe.Close();
	CloseTty();

	stderr_pipe.Open(MakeStringPipe(s).Release());
	if (CanSend())
		ScheduleRead();
}

void
SessionChannel::SetEnv(std::string_view name, std::string_view value)
{
	/* this integer addition cannot overflow because the packet
           size is limited; the 32 is an arbitrary number to limit the
           number of (tiny) environment variables */
	env_size += name.size() + value.size() + 32;

	if (env_size >= MAX_ENV_SIZE)
		throw SSH::Connection::Disconnect{
			SSH::DisconnectReasonCode::BY_APPLICATION,
			"Environment too large"sv,
		};

	// TODO check if already exists?

	env.emplace_front(fmt::format("{}={}", name, value));
}

void
SessionChannel::OnWindowAdjust(std::size_t nbytes)
{
	if (GetSendWindow() == 0 && !GetConnection().IsWriteBlocked())
		/* re-schedule all read events, because we are now
		   allowed to send data again */
		ScheduleRead();

	Channel::OnWindowAdjust(nbytes);
}

std::size_t
SessionChannel::OnBufferedData(std::span<const std::byte> payload)
{
	if (!stdin_enabled) {
		stdin_deferred = true;
		return 0;
	}

	ssize_t nbytes;

	if (stdin_pipe.IsDefined())
		nbytes = stdin_pipe.GetFileDescriptor().Write(payload);
	else if (tty.IsDefined())
		nbytes = tty.GetFileDescriptor().Write(payload);
	else {
		/* do not update receive window if there's no
		   destination */
		max_receive_window = 0;
		return payload.size();
	}

	if (nbytes < 0) {
		const int e = errno;
		if (e == EAGAIN) {
			if (stdin_pipe.IsDefined())
				stdin_pipe.ScheduleWrite();
			else
				tty.ScheduleWrite();

			return 0;
		} else {
			// TODO log error?
			stdin_pipe.Close();

			max_receive_window = 0;
			return payload.size();
		}
	}

	const std::size_t consumed = static_cast<std::size_t>(nbytes);
	if (consumed < payload.size()) {
		if (stdin_pipe.IsDefined())
			stdin_pipe.ScheduleWrite();
		else
			tty.ScheduleWrite();
	}

	/* tell BufferedChannel to send CHANNEL_WINDOW_ADJUST
	   automatically */
	max_receive_window = RECEIVE_WINDOW;

	return consumed;
}

void
SessionChannel::OnBufferedEof()
{
	stdin_pipe.Close();
}

static std::string
LoginShellName(const char *shell) noexcept
{
	const char *slash = strrchr(shell, '/');
	if (slash != nullptr && slash[1] != 0)
		shell = slash + 1;

	return fmt::format("-{}"sv, shell);
}

inline void
SessionChannel::PrepareAddressEnv(PreparedChildProcess &p) noexcept
{
	auto &c = static_cast<Connection &>(GetConnection());

	const auto peer_address = c.GetPeerAddress();
	const auto local_address = c.GetLocalAddress();
	const auto peer_host = HostToString(peer_address);
	const auto local_host = HostToString(c.GetLocalAddress());

	p.PutEnv(fmt::format("SSH_CLIENT={} {} {}"sv,
			     peer_host, peer_address.GetPort(),
			     local_address.GetPort()));

	p.PutEnv(fmt::format("SSH_CONNECTION={} {} {} {}"sv,
			     peer_host, peer_address.GetPort(),
			     local_host, local_address.GetPort()));
}

inline void
SessionChannel::PreparePipes(PreparedChildProcess &p,
			     FdHolder &close_fds)
{
	auto [stdin_r, stdin_w] = CreatePipe();
	auto [stdout_r, stdout_w] = CreatePipe();
	auto [stderr_r, stderr_w] = CreatePipe();

	/* allocate 256 kB for each pipe to maximize
	   throughput */
	constexpr int PIPE_BUFFER_SIZE = 256_KiB;
	stdout_w.SetPipeCapacity(PIPE_BUFFER_SIZE);
	stdin_w.SetPipeCapacity(PIPE_BUFFER_SIZE);

	p.stdin_fd = close_fds.Insert(std::move(stdin_r));
	p.stdout_fd = close_fds.Insert(std::move(stdout_w));
	p.stderr_fd = close_fds.Insert(std::move(stderr_w));

	stdin_w.SetNonBlocking();
	stdin_pipe.Open(stdin_w.Release());
	stdout_pipe.Open(stdout_r.Release());
	stderr_pipe.Open(stderr_r.Release());
}

inline void
SessionChannel::PrepareHome(AllocatorPtr alloc, PreparedChildProcess &p) noexcept
{
	if (const char *home = p.ToContainerPath(alloc, p.GetHome())) {
		if (!p.HasEnv("HOME"sv))
			p.SetEnv("HOME"sv, home);

		if (p.chdir == nullptr)
			p.chdir = home;
	}
}

inline void
SessionChannel::PrepareAgentForward(AllocatorPtr alloc, PreparedChildProcess &p)
{
	auto &c = static_cast<Connection &>(GetConnection());

	agent_forward = std::make_unique<AgentForward>(c, *this);

	const char *source_path = agent_forward->GetPath();
	const char *target_path = "/run/agent-forward.socket";

	// TODO chown instead of chmod
	chmod(source_path, 0666);

	/* copy the mount list before editing it, which is
	   currently a shallow copy pointing to inside the
	   Connection::Translation object */
	p.ns.mount.mounts = Mount::CloneAll(alloc, p.ns.mount.mounts);

	auto *m = alloc.New<Mount>(source_path + 1, target_path, true, false);
	m->type = Mount::Type::BIND_FILE;

	auto i = p.ns.mount.mounts.before_begin();
	while (std::next(i) != p.ns.mount.mounts.end())
		++i;

	p.ns.mount.mounts.insert_after(i, *m);

	p.SetEnv("SSH_AUTH_SOCK", target_path);
}

inline void
SessionChannel::PrepareExec(AllocatorPtr alloc,
			    PreparedChildProcess &p,
			    FdHolder &close_fds)
{
	assert(!agent_forward);

	auto &c = static_cast<Connection &>(GetConnection());

	const std::string_view username = c.GetUsername();
	p.SetEnv("USER", username);
	p.SetEnv("LOGNAME", username);
	p.SetEnv("SHELL", c.GetShell());

	PrepareAddressEnv(p);

	c.PrepareChildProcess(p, close_fds, SSH::Service::SSH);

	if (tty.IsDefined()) {
		p.stdin_fd = p.stdout_fd = p.stderr_fd = close_fds.Insert(std::move(slave_tty));
		p.tty = true;
		p.ns.mount.mount_pts = !debug_mode;
	} else {
		PreparePipes(p, close_fds);
	}

	PrepareHome(alloc, p);

	if (enable_agent_forward) {
		PrepareAgentForward(alloc, p);
	}

	c.PostPrepareChildProcess(p, SSH::Service::SSH);
}

void
SessionChannel::SpawnChildProcess(AllocatorPtr alloc,
				  PreparedChildProcess &&p)
{
	assert(!child);

	auto &c = static_cast<Connection &>(GetConnection());
	auto &spawn_service = c.GetSpawnService();

	if (CanSend())
		ScheduleRead();

	for (const auto &i : env)
		p.PutEnv(i.c_str());

	if (const bool home_read_only = c.GetAuthorizedKeyOptions().home_read_only;
	    home_read_only || home_noexec) {
		p.ns.mount.mounts = Mount::CloneAll(alloc, p.ns.mount.mounts);

		const char *const home = p.GetHome();

		bool found = false;
		for (auto &i : p.ns.mount.mounts) {
			if (i.type == Mount::Type::BIND && i.IsInSourcePath(home)) {
				if (home_read_only)
					i.writable = false;
				if (home_noexec)
					i.exec = false;
				found = true;
			}
		}

		if (!found)
			throw std::runtime_error{"No home mount found for home-read-only/home_noexec"};
	}

	// TODO use a proper process name
	child = spawn_service.SpawnChildProcess("foo", std::move(p));
	child->SetExitListener(*this);
}

#ifdef ENABLE_TRANSLATION

/**
 * Split the command string into command-line parameters.
 *
 * @param strings a container that will hold string allocations for
 * the C string pointers in the #PreparedChildProcess
 */
static void
SplitCmdline(PreparedChildProcess &p, std::forward_list<std::string> &strings,
	     const char *cmd) noexcept
{
	while (true) {
		while (*cmd == ' ')
			++cmd;
		if (*cmd == '\0')
			break;

		auto &s = strings.emplace_front();

		while (*cmd != '\0') {
			char ch = *cmd++;
			if (ch == ' ')
				break;
			else if (ch == '\\') [[unlikely]] {
				if (*cmd == '\0') [[unlikely]] {
					s.push_back(ch);
					break;
				}

				s.push_back(*cmd++);
			} else
				s.push_back(ch);
		}

		p.Append(s.c_str());
	}
}

/**
 * Short rsync options which are followed by a parameter; the rest of
 * the argument is that parameter and not more option letters.
 */
static constexpr std::string_view rsync_short_options_with_parameter = "@BefMT"sv;

/**
 * Is this an rsync option which must not be used by an account that is
 * not allowed to execute arbitrary commands?
 *
 * "--daemon" switches rsync to the "single-use daemon over a remote
 * shell" mode; the "--config" file may then contain a "pre-xfer exec"
 * command which rsync passes to system().  That would give the client
 * arbitrary process execution, which is exactly what the "sftp-only"
 * policy (that this rsync exception lives inside) denies.
 *
 * "--protect-args" (renamed to "--secluded-args" in rsync 3.2.4, but
 * both names and the short option "-s" are still accepted) makes the
 * rsync server read its real argument vector from standard input,
 * i.e. from the SSH channel, and parse it a second time.  That second
 * argument vector never reaches this function, and could therefore
 * smuggle "--daemon" and "--config" past it.
 */
[[gnu::pure]]
static bool
IsForbiddenRsyncOption(std::string_view s) noexcept
{
	if (SkipPrefix(s, "--"sv)) {
		/* a long option; strip the "=VALUE" suffix */
		s = Split(s, '=').first;

		return s == "daemon"sv || s == "config"sv ||
			s == "protect-args"sv || s == "secluded-args"sv;
	}

	if (!SkipPrefix(s, "-"sv) || s.empty())
		/* not an option */
		return false;

	/* a cluster of short options */
	for (const char ch : s) {
		if (ch == 's')
			/* this is "--protect-args" */
			return true;

		if (rsync_short_options_with_parameter.contains(ch))
			/* everything after this option is its
			   parameter, not another option */
			break;
	}

	return false;
}

inline Co::Task<bool>
SessionChannel::ExecRsync(const char *cmd, const ExecuteOptions &execute_options)
{
	assert(StringStartsWith(cmd, "rsync "sv));

	const auto &c = static_cast<Connection &>(GetConnection());
	assert(c.IsRsyncAllowed());

	if (execute_options.execute == nullptr)
		throw std::runtime_error{"No EXECUTE"};

	/* throttle if the spawner is under pressure */
	co_await CoEnqueueSpawner(c.GetSpawnService());

	Allocator alloc;
	FdHolder close_fds;
	PreparedChildProcess p;

	c.PrepareChildProcess(p, close_fds, execute_options.child_options);
	PreparePipes(p, close_fds);

	/* change to the home directory, but do not set $HOME (and
	   remove it if the translation server has set it), because
	   popt (rsync's option parser) would read the client-writable
	   $HOME/.popt, which may contain "exec" entries */
	p.RemoveEnv("HOME"sv);

	if (p.chdir == nullptr)
		p.chdir = p.ToContainerPath(alloc, p.GetHome());

	const UniqueFileDescriptor exec_fd = OpenPath(execute_options.execute);
	p.exec_fd = exec_fd;

	std::forward_list<std::string> strings;
	SplitCmdline(p, strings, cmd);

	if (std::any_of(strings.begin(), strings.end(), IsForbiddenRsyncOption))
		throw std::runtime_error{"Forbidden rsync option"};

	if (execute_options.process_name != nullptr)
		p.SetProcessName(execute_options.process_name);

	SpawnChildProcess(alloc, std::move(p));

	co_await CoWaitSpawnCompletion{*child};

	EnableStdin();
	co_return true;
}

[[gnu::noinline]]
[[gnu::pure]]
static const char *
ShellUnescapeOneSingleQuoted(AllocatorPtr alloc, const char *src) noexcept
{
	char *buffer = alloc.NewArray<char>(strlen(src) + 1), *dest = buffer;

	bool quote = false;
	while (true) {
		char ch = *src++;

		if (ch == '\0') {
			if (quote)
				return nullptr;

			*dest = '\0';
			return buffer;
		} else if (ch == '\'') {
			quote = !quote;
		} else {
			if (ch == '\\') {
				ch = *src++;
				if (ch == '\0')
					return nullptr;
			}

			*dest++ = ch;
		}
	}
}

inline Co::Task<bool>
SessionChannel::ExecGit(const char *cmd, const char *default_exec_path,
			const char *arg,
			const ExecuteOptions &execute_options)
{
	const auto &c = static_cast<Connection &>(GetConnection());

	Allocator alloc;

	const char *const unescaped_arg = ShellUnescapeOneSingleQuoted(alloc, arg);
	if (unescaped_arg == nullptr)
		co_return false;

	if (*unescaped_arg == '-')
		/* this must be a repository path, not an option
		   (e.g. "--help" would run "git help", which executes
		   the "man.<tool>.cmd" from the client-writable
		   repository config) */
		co_return false;

	/* throttle if the spawner is under pressure */
	co_await CoEnqueueSpawner(c.GetSpawnService());

	FdHolder close_fds;
	PreparedChildProcess p;

	c.PrepareChildProcess(p, close_fds, execute_options.child_options);
	PreparePipes(p, close_fds);
	PrepareHome(alloc, p);

	p.exec_path = execute_options.execute != nullptr
		? execute_options.execute
		: default_exec_path;

	p.Append(cmd);
	p.Append(unescaped_arg);

	/* ignore the client-writable ~/.gitconfig and
	   $XDG_CONFIG_HOME/git/config; this is "protected
	   configuration" which may contain options like
	   "uploadpack.packObjectsHook" */
	p.PutEnv("GIT_CONFIG_GLOBAL=/dev/null");

	/* never fetch from promisor remotes (e.g. index-pack
	   resolving a thin pack), because that runs commands from
	   the repository config such as "core.sshCommand" */
	p.PutEnv("GIT_NO_LAZY_FETCH=1");

	/* refuse all transports (for git versions older than 2.45
	   which ignore GIT_NO_LAZY_FETCH); this cannot be
	   overridden by "protocol.*.allow"; "\n" because an empty
	   string would allow the empty helper name, and no alias
	   can be named "remote-\n" */
	p.PutEnv("GIT_ALLOW_PROTOCOL=\n");

	/* override configuration options (from the client-writable
	   repository config) which make git execute commands */
	p.PutEnv("GIT_CONFIG_COUNT=15");
	p.PutEnv("GIT_CONFIG_KEY_0=core.alternateRefsCommand");
	p.PutEnv("GIT_CONFIG_VALUE_0=true");
	p.PutEnv("GIT_CONFIG_KEY_1=core.fsmonitor");
	p.PutEnv("GIT_CONFIG_VALUE_1=false");
	p.PutEnv("GIT_CONFIG_KEY_2=core.hooksPath");
	p.PutEnv("GIT_CONFIG_VALUE_2=/dev/null");
	p.PutEnv("GIT_CONFIG_KEY_3=receive.denyCurrentBranch");
	p.PutEnv("GIT_CONFIG_VALUE_3=refuse");
	p.PutEnv("GIT_CONFIG_KEY_4=gpg.program");
	p.PutEnv("GIT_CONFIG_VALUE_4=false");
	p.PutEnv("GIT_CONFIG_KEY_5=gpg.x509.program");
	p.PutEnv("GIT_CONFIG_VALUE_5=false");
	p.PutEnv("GIT_CONFIG_KEY_6=gpg.ssh.program");
	p.PutEnv("GIT_CONFIG_VALUE_6=false");

	/* no automatic "git maintenance"/"git gc" which would
	   execute "gc.recentObjectsHook" */
	p.PutEnv("GIT_CONFIG_KEY_7=receive.autogc");
	p.PutEnv("GIT_CONFIG_VALUE_7=false");

	/* disable all hooks of the events git-receive-pack runs,
	   including config-defined hooks ("hook.<name>.command",
	   git 2.54+) which core.hooksPath doesn't affect; this
	   per-event switch needs git 2.55 */
	p.PutEnv("GIT_CONFIG_KEY_8=hook.pre-receive.enabled");
	p.PutEnv("GIT_CONFIG_VALUE_8=false");
	p.PutEnv("GIT_CONFIG_KEY_9=hook.update.enabled");
	p.PutEnv("GIT_CONFIG_VALUE_9=false");
	p.PutEnv("GIT_CONFIG_KEY_10=hook.post-receive.enabled");
	p.PutEnv("GIT_CONFIG_VALUE_10=false");
	p.PutEnv("GIT_CONFIG_KEY_11=hook.post-update.enabled");
	p.PutEnv("GIT_CONFIG_VALUE_11=false");
	p.PutEnv("GIT_CONFIG_KEY_12=hook.reference-transaction.enabled");
	p.PutEnv("GIT_CONFIG_VALUE_12=false");
	p.PutEnv("GIT_CONFIG_KEY_13=hook.proc-receive.enabled");
	p.PutEnv("GIT_CONFIG_VALUE_13=false");
	p.PutEnv("GIT_CONFIG_KEY_14=hook.push-to-checkout.enabled");
	p.PutEnv("GIT_CONFIG_VALUE_14=false");

	if (execute_options.process_name != nullptr)
		p.SetProcessName(execute_options.process_name);

	SpawnChildProcess(alloc, std::move(p));

	co_await CoWaitSpawnCompletion{*child};

	EnableStdin();
	co_return true;
}

#endif

inline Co::Task<bool>
SessionChannel::Exec(const char *cmd)
{
	const auto &c = static_cast<Connection &>(GetConnection());
	if (!c.IsExecAllowed()) {
		if (c.HasForcedCommand())
			/* with a forced command, we can't allow
			   exceptions rsync and git */
			co_return false;

#ifdef ENABLE_TRANSLATION
		/* "exec" is not allowed, but the translation server
		   may have allowed a few exceptions: */

		/* to ensure that nothing executes anything from the
		   home directory (e.g. git hooks), remount it
		   "noexec" */
		home_noexec = true;

		if (cmd != nullptr && c.IsRsyncAllowed() &&
		    StringStartsWith(cmd, "rsync --server "sv)) {
			if (const auto *execute_options = c.GetRsyncExecuteOptions()) {
				co_return co_await ExecRsync(cmd, *execute_options);
			}
		}

		if (cmd != nullptr) {
			if (const char *arg = StringAfterPrefix(cmd, "git-receive-pack "sv)) {
				if (const auto *execute_options = c.GetGitReceivePackExecuteOptions()) {
					co_return co_await ExecGit("git-receive-pack", "/usr/bin/git-receive-pack",
								   arg, *execute_options);
				}
			}

			if (const char *arg = StringAfterPrefix(cmd, "git-upload-pack "sv)) {
				if (const auto *execute_options = c.GetGitUploadPackExecuteOptions()) {
					co_return co_await ExecGit("git-upload-pack", "/usr/bin/git-upload-pack",
								   arg, *execute_options);
				}
			}
		}
#endif

		if (c.IsSftpOnly() && c.GetListener().GetExecRejectStderr()) {
			SetStderrString("Shell access denied (SFTP only).\r\n"sv);
			co_return true;
		}

		co_return false;
	}

	/* throttle if the spawner is under pressure */
	co_await CoEnqueueSpawner(c.GetSpawnService());

	Allocator alloc;
	FdHolder close_fds;
	PreparedChildProcess p;

	PrepareExec(alloc, p, close_fds);

	const char *const shell = c.GetShell();

	if (!c.GetAuthorizedKeyOptions().command.empty()) {
		if (cmd != nullptr)
			p.SetEnv("SSH_ORIGINAL_COMMAND"sv, cmd);

		cmd = c.GetAuthorizedKeyOptions().command.c_str();
	}

	std::string login_shell_name;

	if (cmd != nullptr) {
		p.args.push_back(shell);
		p.args.push_back("-c");
		p.args.push_back(cmd);
	} else {
		p.exec_path = shell;
		p.args.push_back((login_shell_name = LoginShellName(shell)).c_str());
	}

	SpawnChildProcess(alloc, std::move(p));

	co_await CoWaitSpawnCompletion{*child};

	EnableStdin();
	co_return true;
}

static void
ApplyTerminalModes(FileDescriptor fd, std::span<const std::byte> src) noexcept
{
	struct termios tio;

	if (tcgetattr(fd.Get(), &tio) < 0)
		return;

	SSH::ParseTerminalModes(tio, src);
	tcsetattr(fd.Get(), TCSANOW, &tio);
}

#ifdef ENABLE_TRANSLATION

inline void
SessionChannel::PrepareSftpServer(AllocatorPtr alloc,
				  PreparedChildProcess &p,
				  FdHolder &close_fds,
				  const ChildOptions &child_options,
				  UniqueFileDescriptor &&exec_fd)
{
	const auto &c = static_cast<Connection &>(GetConnection());
	assert(c.IsSftpAllowed());

	/* sftp-server wants to know its own username */
	p.SetEnv("USER", c.GetUsername());

	c.PrepareChildProcess(p, close_fds, child_options);
	PreparePipes(p, close_fds);
	PrepareHome(alloc, p);

	p.exec_fd = close_fds.Insert(std::move(exec_fd));
	p.Append("sftp-server");
}

#endif // ENABLE_TRANSLATION

inline void
SessionChannel::PrepareSftpServer(AllocatorPtr alloc,
				  PreparedChildProcess &p,
				  FdHolder &close_fds,
				  const char *path)
{
	const auto &c = static_cast<Connection &>(GetConnection());
	assert(c.IsSftpAllowed());

	const std::string_view username = c.GetUsername();
	p.SetEnv("USER", username);
	p.SetEnv("LOGNAME", username);

	c.PrepareChildProcess(p, close_fds, SSH::Service::SSH);
	PreparePipes(p, close_fds);
	PrepareHome(alloc, p);

	p.Append(path);
}

inline void
SessionChannel::PrepareSftpServer(AllocatorPtr alloc,
				  PreparedChildProcess &p,
				  FdHolder &close_fds)
{
	assert(!tty.IsDefined());

	[[maybe_unused]] const auto &c = static_cast<Connection &>(GetConnection());
	assert(c.IsSftpAllowed());

#ifdef ENABLE_TRANSLATION
	if (const auto *execute_options = c.GetSftpExecuteOptions();
	    execute_options != nullptr) {
		if (execute_options->execute != nullptr) {
			PrepareSftpServer(alloc, p, close_fds,
					  execute_options->child_options,
					  OpenReadOnly(execute_options->execute));
			return;
		}

		if (UniqueFileDescriptor sftp_server;
		    sftp_server.OpenReadOnly("/usr/lib/cm4all/openssh/libexec/sftp-server")) {
			PrepareSftpServer(alloc, p, close_fds,
					  execute_options->child_options,
					  std::move(sftp_server));
			return;
		}
	}
#endif

	PrepareSftpServer(alloc, p, close_fds, "/usr/lib/openssh/sftp-server");
}

inline Co::EagerTask<bool>
SessionChannel::StartSftpServer()
{
	const auto &c = static_cast<Connection &>(GetConnection());

	if (!c.IsSftpAllowed())
		co_return false;

	if (tty.IsDefined())
		/* refuse to run SFTP with a pty */
		co_return false;

	/* throttle if the spawner is under pressure */
	co_await CoEnqueueSpawner(c.GetSpawnService());

	Allocator alloc;
	FdHolder close_fds;
	PreparedChildProcess p;

	try {
		PrepareSftpServer(alloc, p, close_fds);
		SpawnChildProcess(alloc, std::move(p));
		co_await CoWaitSpawnCompletion{*child};
		EnableStdin();
		co_return true;
	} catch (...) {
		logger.Fmt(1, "Failed to spawn SFTP server: {}", std::current_exception());

		if (c.GetListener().GetVerboseErrors()) {
			SetStderrString(fmt::format("Failed to spawn SFTP server: {}\r\n",
						    std::current_exception()));
			co_return true;
		}

		co_return false;
	}
}

static struct winsize
ReadWindowSize(SSH::Deserializer &d)
{
	struct winsize ws{};
	ws.ws_col = d.ReadU32();
	ws.ws_row = d.ReadU32();
	ws.ws_xpixel = d.ReadU32();
	ws.ws_ypixel = d.ReadU32();
	return ws;
}

/**
 * Is the client allowed to set this environment variable?
 *
 * This is currently hard-coded and follows the default OpenSSH
 * configuration on Debian: `AcceptEnv LANG LC_* COLORTERM NO_COLOR`.
 */
static constexpr bool
IsAllowedEnv(std::string_view name) noexcept
{
	return name == "LANG"sv ||
		name.starts_with("LC_"sv) ||
		name == "COLORTERM"sv ||
		name == "NO_COLOR"sv;
}

Co::EagerTask<bool>
SessionChannel::OnRequest(std::string_view request_type,
			  std::span<const std::byte> type_specific)
{
	const auto &c = static_cast<Connection &>(GetConnection());

	logger.Fmt(2, "ChannelRequest {:?}"sv, request_type);

	if (start_requested)
		co_return OnLateRequest(request_type, type_specific);

	if (request_type == "exec"sv) {
		SSH::Deserializer d{type_specific};
		const std::string command{d.ReadString()};
		d.ExpectEnd();

		static constexpr std::size_t MAX_LOG_SIZE = 256;
		logger.Fmt(3, "  exec {:?}{}"sv,
			   command.size() > MAX_LOG_SIZE ? command.substr(0, MAX_LOG_SIZE) : command,
			   command.size() > MAX_LOG_SIZE ? "…"sv : ""sv);

		if (command.size() + env_size > MAX_ENV_SIZE) {
			if (c.GetListener().GetExecRejectStderr()) {
				/* the stderr pipe is now in use; no
				   other process may be started on this
				   channel */
				start_requested = true;
				SetStderrString("Command too long\r\n"sv);
				co_return true;
			}

			co_return false;
		}

		start_requested = true;

		try {
			co_return co_await Exec(command.c_str());
		} catch (...) {
			logger.Fmt(1, "Failed to spawn child process: {}", std::current_exception());

			if (c.GetListener().GetVerboseErrors()) {
				SetStderrString(fmt::format("Failed to execute: {}\r\n",
							    std::current_exception()));
				co_return true;
			}

			co_return false;
		}
	} else if (request_type == "shell"sv) {
		start_requested = true;

		try {
			co_return co_await Exec(nullptr);
		} catch (...) {
			logger.Fmt(1, "Failed to spawn shell: {}", std::current_exception());

			if (c.GetListener().GetVerboseErrors()) {
				SetStderrString(fmt::format("Failed to spawn shell: {}\r\n",
							    std::current_exception()));
				co_return true;
			}

			co_return false;
		}
	} else if (request_type == "subsystem"sv) {
		SSH::Deserializer d{type_specific};
		const std::string_view subsystem_name{d.ReadString()};
		d.ExpectEnd();

		logger.Fmt(3, "  subsystem {:?}"sv, subsystem_name);

		if (subsystem_name == "sftp"sv) {
			start_requested = true;
			co_return co_await StartSftpServer();
		} else
			co_return false;
	} else if (request_type == "pty-req"sv) {
		if (!c.IsExecAllowed() || c.GetAuthorizedKeyOptions().no_pty) {
			if (c.IsSftpOnly() && c.GetListener().GetExecRejectStderr())
				/* fake a positive response (but
				   ignore the request) if this is
				   SFTP-only */
				co_return true;

			co_return false;
		}

		auto &pu = GetPerUserData();
		if (pu.n_ptys >= pu.MAX_PTYS)
			co_return false;

		SSH::Deserializer d{type_specific};
		const auto term = d.ReadString();
		const auto ws = ReadWindowSize(d);
		const auto encoded_terminal_modes = d.ReadLengthEncoded();
		d.ExpectEnd();

		int master, slave;

		if (openpty(&master, &slave, nullptr, nullptr, &ws) < 0) {
			logger(1, std::make_exception_ptr(MakeErrno("openpty() failed")));
			co_return false;
		}

		slave_tty = UniqueFileDescriptor{AdoptTag{}, slave};
		slave_tty.EnableCloseOnExec();

		CloseTty();

		++GetPerUserData().n_ptys;
		tty.Open(FileDescriptor{master});
		tty.GetFileDescriptor().EnableCloseOnExec();
		tty.GetFileDescriptor().SetNonBlocking();

		if (!encoded_terminal_modes.empty())
			ApplyTerminalModes(slave_tty, encoded_terminal_modes);

		SetEnv("TERM"sv, term);

		co_return true;
	} else if (request_type == "env"sv) {
		if (!c.IsExecAllowed())
			co_return false;

		SSH::Deserializer d{type_specific};
		const auto name = d.ReadString();
		const auto value = d.ReadString();
		d.ExpectEnd();

		if (!IsAllowedEnv(name))
			co_return false;

		SetEnv(name, value);
		co_return true;
	} else if (request_type == "agent-req"sv || request_type == "auth-agent-req@openssh.com"sv) {
		enable_agent_forward = true;
		co_return true;
	} else
		co_return false;

	// TOOD "signal"
}

inline bool
SessionChannel::OnLateRequest(std::string_view request_type,
			      std::span<const std::byte> type_specific)
{
	if (request_type == "window-change"sv) {
		if (!tty.IsDefined())
			return false;

		SSH::Deserializer d{type_specific};
		const auto ws = ReadWindowSize(d);
		d.ExpectEnd();

		if (ioctl(tty.GetFileDescriptor().Get(), TIOCSWINSZ, &ws) < 0)
			throw MakeErrno("ioctl(TIOCSWINSZ) failed");

		return true;
	} else
		return false;
}

void
SessionChannel::OnWriteBlocked() noexcept
{
	if (GetSendWindow() > 0)
		CancelRead();
}

void
SessionChannel::OnWriteUnblocked() noexcept
{
	if (GetSendWindow() > 0)
		ScheduleRead();
}

void
SessionChannel::OnTtyReady([[maybe_unused]] unsigned events) noexcept
try {
	if (events == PipeEvent::HANGUP) {
		CloseTty();
		MaybeSendEofAndClose();
		return;
	}

	if (events & PipeEvent::WRITE) {
		tty.CancelOnlyWrite();
		if (!ReadBuffer()) [[unlikely]]
			return;
	}

	if ((events & PipeEvent::READ) == 0)
		return;

	std::byte buffer[4_KiB];
	std::span<std::byte> dest{buffer};

	if (GetSendWindow() < dest.size()) {
		dest = dest.first(GetSendWindow());
		assert(!dest.empty());
	}

	auto nbytes = tty.GetFileDescriptor().Read(dest);
	if (nbytes > 0) {
		SendData(dest.first(nbytes));

		if (GetSendWindow() == 0)
			CancelRead();
	} else {
		CloseTty();
		MaybeSendEofAndClose();
	}
} catch (...) {
	GetConnection().CloseError(std::current_exception());
}

void
SessionChannel::OnStdinReady([[maybe_unused]] unsigned events) noexcept
try {
	stdin_pipe.Cancel();

	ReadBuffer();
} catch (...) {
	GetConnection().CloseError(std::current_exception());
}

void
SessionChannel::OnStdoutReady([[maybe_unused]] unsigned events) noexcept
try {
	std::byte buffer[4_KiB];
	std::span<std::byte> dest{buffer};
	if (GetSendWindow() < dest.size()) {
		dest = dest.first(GetSendWindow());
		assert(!dest.empty());
	}

	auto nbytes = stdout_pipe.GetFileDescriptor().Read(dest);
	if (nbytes > 0) {
		SendData(dest.first(nbytes));

		if (GetSendWindow() == 0)
			CancelRead();
	} else {
		stdout_pipe.Close();
		MaybeSendEofAndClose();
	}
} catch (...) {
	GetConnection().CloseError(std::current_exception());
}

void
SessionChannel::OnStderrReady([[maybe_unused]] unsigned events) noexcept
try {
	std::byte buffer[4_KiB];
	std::span<std::byte> dest{buffer};
	if (GetSendWindow() < dest.size()) {
		dest = dest.first(GetSendWindow());
		assert(!dest.empty());
	}

	auto nbytes = stderr_pipe.GetFileDescriptor().Read(dest);
	if (nbytes > 0) {
		SendStderr(dest.first(nbytes));

		if (GetSendWindow() == 0)
			CancelRead();
	} else {
		stderr_pipe.Close();
		MaybeSendEofAndClose();
	}
} catch (...) {
	GetConnection().CloseError(std::current_exception());
}

void
SessionChannel::OnChildProcessExit(int status) noexcept
try {
	child = {};
	stdin_pipe.Close();

	if (WIFSIGNALED(status)) {
		const char *signal_name = sigdescr_np(WTERMSIG(status));

		SendExitSignal(signal_name != nullptr ? signal_name : "UNKNOWN",
			       WCOREDUMP(status),
			       {});
	} else {
		SendExitStatus(WEXITSTATUS(status));
	}

	CloseIfInactive();
} catch (...) {
	GetConnection().CloseError(std::current_exception());
}

void
SessionChannel::OnAgentForwardError(std::exception_ptr &&error) noexcept
{
	assert(agent_forward);
	agent_forward.reset();

	logger.Fmt(1, "Agent forwarding error: {}", error);
}
