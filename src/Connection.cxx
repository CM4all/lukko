// SPDX-License-Identifier: BSD-2-Clause
// Copyright CM4all GmbH
// author: Max Kellermann <max.kellermann@ionos.com>

#include "Connection.hxx"
#include "Instance.hxx"
#include "Listener.hxx"
#include "SessionChannel.hxx"
#include "SocketChannel.hxx"
#include "SocketForwardListener.hxx"
#include "RConnect.hxx"
#include "RBind.hxx"
#include "Delegate.hxx"
#include "DebugMode.hxx"
#include "ProxyConnectionHandler.hxx"
#include "OptionsRequest.hxx"
#include "key/Parser.hxx"
#include "key/Key.hxx"
#include "key/TextFile.hxx"
#include "key/Fingerprint.hxx"
#include "ssh/AuthMethods.hxx"
#include "ssh/Protocol.hxx"
#include "ssh/MakePacket.hxx"
#include "ssh/ParsePacket.hxx"
#include "ssh/Deserializer.hxx"
#include "ssh/Channel.hxx"
#include "lib/fmt/ExceptionFormatter.hxx"
#include "lib/fmt/SocketAddressFormatter.hxx"
#include "lib/fmt/ToBuffer.hxx"
#include "spawn/Prepared.hxx"
#include "event/co/Sleep.hxx"
#include "event/net/CoConnectSocket.hxx"
#include "system/Arch.hxx"
#include "net/FormatAddress.hxx"
#include "net/AddressInfo.hxx"
#include "net/Resolver.hxx"
#include "net/SocketAddress.hxx"
#include "net/SocketError.hxx"
#include "net/StaticSocketAddress.hxx"
#include "net/ToString.hxx"
#include "net/UniqueSocketDescriptor.hxx"
#include "io/Beneath.hxx"
#include "io/FileAt.hxx"
#include "io/UniqueFileDescriptor.hxx"
#include "co/InvokeTask.hxx"
#include "co/MultiAwaitable.hxx"
#include "co/Task.hxx"
#include "time/Cast.hxx"
#include "util/AllocatedArray.hxx"
#include "util/ByteSizes.hxx"
#include "util/Cancellable.hxx"
#include "util/CharUtil.hxx"
#include "util/DeleteDisposer.hxx"
#include "util/Exception.hxx" // for GetFullMessage()
#include "util/StringAPI.hxx"
#include "util/StringCompare.hxx"
#include "util/StringList.hxx"
#include "util/StringSplit.hxx"
#include "util/StringVerify.hxx"

#ifdef ENABLE_TRANSLATION
#include "translation/LoginGlue.hxx"
#include "translation/Response.hxx"
#include "translation/ExecuteOptions.hxx"
#include "AllocatorPtr.hxx"
#endif // ENABLE_TRANSLATION

#ifdef ENABLE_POND
#include "net/log/Datagram.hxx"
#include "net/log/Send.hxx"
#endif

#include <fmt/core.h>

#include <optional>

#include <fcntl.h> // for O_*
#include <netdb.h> // for struct addrinfo
#include <pwd.h>
#include <sys/stat.h>

using std::string_view_literals::operator""sv;

#ifdef ENABLE_TRANSLATION

struct Connection::Translation {
	/**
	 * A copy of the username.  We need this copy if
	 * TranslateService() is called during the authentication
	 * phase (e.g. by OpenInHome() / DelegateOpen()), when
	 * #username is not yet set.
	 */
	const std::string user;

	Allocator alloc;
	TranslateResponse response;

	/**
	 * Was this response obtained with a password?  If yes, it
	 * must not be reused for requests without a password.
	 */
	const bool with_password;

	/**
	 * The translation response for "SERVICE=sftp".  It is loaded
	 * on demand.
	 */
	const ExecuteOptions *const sftp_options;

	/**
	 * The translation response for "SERVICE=rsync".  It is loaded
	 * on demand.
	 */
	const ExecuteOptions *const rsync_options;

	/**
	 * The translation response for "SERVICE=git-receive-pack".
	 * It is loaded from
	 * TranslateResponse::service_execute_options.
	 */
	const ExecuteOptions *const git_receive_pack_options;

	/**
	 * The translation response for "SERVICE=git-upload-pack".
	 * It is loaded from
	 * TranslateResponse::service_execute_options.
	 */
	const ExecuteOptions *const git_upload_pack_options;

	Translation(std::string_view _user,
		    Allocator &&_alloc,
		    TranslateResponse &&_response,
		    bool _with_password) noexcept;
};

inline
Connection::Translation::Translation(std::string_view _user,
				     Allocator &&_alloc,
				     TranslateResponse &&_response,
				     bool _with_password) noexcept
	:user(_user),
	 alloc(std::move(_alloc)),
	 response(std::move(_response)),
	 with_password(_with_password),
	 sftp_options(response.service_execute_options.Get("sftp"sv)),
	 rsync_options(response.service_execute_options.Get("rsync"sv)),
	 git_receive_pack_options(response.service_execute_options.Get("git-receive-pack"sv)),
	 git_upload_pack_options(response.service_execute_options.Get("git-upload-pack"sv))
{
}

static void
CheckChildOptions(const ChildOptions &options)
{
	if (options.uid_gid.effective_uid == UidGid::UNSET_UID)
		throw std::invalid_argument{"Translation response contains no UID"};

	if (options.uid_gid.effective_gid == UidGid::UNSET_GID)
		throw std::invalid_argument{"Translation response contains no GID"};

	if (!options.HasHome())
		throw std::invalid_argument{"Translation response contains no HOME"};
}

static void
CheckExecuteOptions(const ExecuteOptions &options)
{
	CheckChildOptions(options.child_options);
}

static void
CheckTranslateResponse(const TranslateResponse &response)
{
	// status must have been checked already
	assert(response.status == HttpStatus{});

	if (response.execute_options != nullptr)
		CheckExecuteOptions(*response.execute_options);
}

#endif // ENABLE_TRANSLATION

struct Connection::ProxyHandlers {
	ProxyConnectionHandler in, out;

	[[nodiscard]]
	ProxyHandlers(SSH::Connection &_in, SSH::Connection &_out) noexcept
		:in(_in, _out), out(_out, _in)
	{
		in.SetOther(out);
		out.SetOther(in);
	}
};

Connection::Connection(Instance &_instance, Listener &_listener,
		       PerClientAccounting *per_client,
		       UniqueSocketDescriptor _fd, SocketAddress _peer_address)
	:SSH::WithSimpleHostKeyChooser(_listener.GetHostKeys()),
	 SSH::Connection(_instance.GetEventLoop(), std::move(_fd),
			 _listener,
			 WithSimpleHostKeyChooser::host_key_chooser),
	 instance(_instance), listener(_listener),
	 peer_address(_peer_address),
	 local_address(GetSocket().GetLocalAddress()),
#ifdef ENABLE_POND
	 peer_host(listener.GetPondSocket().IsDefined() ? HostToString(peer_address) : std::string{}),
#endif
	 logger(StringLoggerDomain{ToString(peer_address)}),
	 auth_timeout(_instance.GetEventLoop(), BIND_THIS_METHOD(OnAuthTimeout))
{
	SetMetrics(instance.ssh_metrics);

	auth_timeout.Schedule(std::chrono::seconds{10});

	if (per_client != nullptr)
		per_client->AddConnection(accounting);
}

Connection::~Connection() noexcept
{
	socket_forward_listeners.clear_and_dispose(DeleteDisposer{});

	if (log_disconnect)
		LogFmt("Disconnected");
}

void
Connection::Terminate() noexcept
{
	if (log_disconnect) {
		log_disconnect = false;
		LogFmt("Terminating connection");
	}

	++instance.counters.n_terminated_connections;

	DoDisconnect(SSH::DisconnectReasonCode::CONNECTION_LOST,
		     "Account disabled"sv);
}

void
Connection::LogVFmt(fmt::string_view format_str, fmt::format_args args) noexcept
{
	constexpr unsigned level = 1;
	bool enabled = CheckLogLevel(level);

#ifdef ENABLE_POND
	const auto pond_socket = listener.GetPondSocket();
	if (pond_socket.IsDefined())
		enabled = true;
#endif

	if (!enabled)
		return;

	const auto message_buffer = VFmtBuffer<2048>(format_str, args);
	const std::string_view message{message_buffer};
	logger(1, message);

#ifdef ENABLE_POND
	if (!pond_socket.IsDefined())
		return;

	Net::Log::Datagram log_datagram{
		.timestamp = Net::Log::FromSystem(GetEventLoop().SystemNow()),
		.remote_host = peer_host.c_str(),
		.message = message,
		.type = Net::Log::Type::SSH,
	};

#ifdef ENABLE_TRANSLATION
	if (translation)
		log_datagram.site = translation->response.site;
#endif

	try {
		Net::Log::Send(pond_socket, log_datagram);
	} catch (...) {
		logger(1, std::current_exception());
	}
#endif // ENABLE_POND
}

SpawnService &
Connection::GetSpawnService() const noexcept
{
	return instance.GetSpawnService();
}

#ifdef ENABLE_TRANSLATION

inline Co::Task<const TranslateResponse &>
Connection::LazyTranslate(const char *translation_server,
			  std::string_view new_username,
			  std::string_view password) noexcept
{
	assert(!translation || new_username == translation->user);

	if (translation && !translation->with_password && password.empty())
		co_return translation->response;

	Allocator alloc;
	TranslateResponse response;

	try {
		response = co_await
			TranslateLogin(GetEventLoop(), alloc, translation_server,
				       "ssh"sv, listener.GetTag(),
				       new_username, password,
				       listener.HasProxyTo());
	} catch (...) {
		++instance.counters.n_translation_errors;
		logger(1, "Translation server error: ", std::current_exception());
		accounting.UpdateTokenBucket(2);
		throw Disconnect{
			SSH::DisconnectReasonCode::SERVICE_NOT_AVAILABLE,
			"Configuration server failed"sv,
		};
	}

	translation = std::make_unique<Translation>(new_username,
						    std::move(alloc),
						    std::move(response),
						    !password.empty());
	co_return translation->response;
}

const TranslateResponse *
Connection::GetTranslationResponse() const noexcept
{
	return translation
		? &translation->response
		: nullptr;
}

const ChildOptions *
Connection::GetNetworkChildOptions() const noexcept
{
	return translation && translation->response.execute_options
		? &translation->response.execute_options->child_options
		: nullptr;
}

const ExecuteOptions *
Connection::GetSftpExecuteOptions() const noexcept
{
	return translation
		? translation->sftp_options
		: nullptr;
}

const ExecuteOptions *
Connection::GetRsyncExecuteOptions() const noexcept
{
	return translation
		? translation->rsync_options
		: nullptr;
}

const ExecuteOptions *
Connection::GetGitReceivePackExecuteOptions() const noexcept
{
	return translation
		? translation->git_receive_pack_options
		: nullptr;
}

const ExecuteOptions *
Connection::GetGitUploadPackExecuteOptions() const noexcept
{
	return translation
		? translation->git_upload_pack_options
		: nullptr;
}

const ExecuteOptions &
Connection::GetExecuteOptions(SSH::Service service) const noexcept
{
	assert(translation);

	switch (service) {
	case SSH::Service::SSH:
		assert(translation->response.execute_options != nullptr);
		return *translation->response.execute_options;

	case SSH::Service::SFTP:
		assert(IsSftpAllowed());

		if (translation->sftp_options != nullptr)
			return *translation->sftp_options;

		/* fall back to the top-level ExecuteOptions */
		assert(translation->response.execute_options != nullptr);
		return *translation->response.execute_options;
	}

	std::unreachable();
}

void
Connection::PrepareChildProcess(PreparedChildProcess &p,
				FdHolder &close_fds,
				const ChildOptions &options)
{
	options.CopyTo(p, close_fds);

	if (p.cgroup != nullptr && p.cgroup->IsDefined() &&
	    p.cgroup_session == nullptr) {
		/* create a session cgroup for each SSH
		   session */
		static unsigned session_id_counter = 0;
		p.strings.emplace_front(fmt::format("session-{}", ++session_id_counter));
		p.cgroup_session = p.strings.front().c_str();
	}
}

void
Connection::PrepareChildProcess(PreparedChildProcess &p,
				FdHolder &close_fds,
				const ExecuteOptions &options)
{
	PrepareChildProcess(p, close_fds, options.child_options);

	p.exec_path = options.execute;
}

bool
Connection::HasTag(std::string_view tag) const noexcept
{
	if (translation == nullptr || translation->response.execute_options == nullptr)
		return false;

	return StringListContains(translation->response.execute_options->child_options.tag, '\0', tag);
}

#endif // ENABLE_TRANSLATION

bool
Connection::IsForwardingAllowed() const noexcept
{
	if (authorized_key_options.no_port_forwarding)
		return false;

	if (!IsExecAllowed())
		/* if arbitrary exec is not allowed, this is a
		   restricted account and we don't allow forwarding */
		return false;

#ifdef ENABLE_TRANSLATION
	if (translation && translation->response.execute_options != nullptr &&
	    translation->response.execute_options->child_options.ns.enable_network)
		/* if the user is supposed to run in an isolated
		   network namespace, refuse to open TCP connections
		   anywhere */
		return false;
#endif

	return true;
}

inline bool
Connection::IsLocalForwardingAllowed() const noexcept
{
	if (authorized_key_options.no_port_forwarding)
		/* this isn't really "port" forwarding, but OpenSSH
		   checks the same option for local sockets */
		return false;

	if (!IsExecAllowed())
		/* if arbitrary exec is not allowed, this is a
		   restricted account and we don't allow forwarding */
		return false;

	return true;
}

inline const char *
Connection::GetHome() const noexcept
{
#ifdef ENABLE_TRANSLATION
	if (translation && translation->response.execute_options != nullptr)
		return translation->response.execute_options->child_options.GetHome();
#endif // ENABLE_TRANSLATION

	if (!home_path.empty())
		return home_path.c_str();

	return nullptr;
}

UniqueFileDescriptor
Connection::OpenHome() const noexcept
{
	UniqueFileDescriptor fd;

	if (const char *home = GetHome())
		(void)fd.Open(home, O_PATH|O_DIRECTORY);

	return fd;
}

Co::Task<UniqueFileDescriptor>
Connection::OpenInHome(const char *path) const noexcept
{
	if (auto home = OpenHome(); home.IsDefined()) {
		if (auto fd = TryOpenReadOnlyBeneath({home, path});
		    fd.IsDefined() || errno != EACCES)
			co_return fd;
	}

	/* the plain open failed with EACCES; try again while
	   impersonating the target user */

	if (IsSftpAllowed()) {
		try {
			co_return co_await DelegateOpen(*this, path);
		} catch (...) {
			// TODO log error?
		}
	}

	co_return UniqueFileDescriptor{};
}

const char *
Connection::GetShell() const noexcept
{
#ifdef ENABLE_TRANSLATION
	if (translation && translation->response.execute_options != nullptr &&
	    translation->response.execute_options->shell != nullptr)
		return translation->response.execute_options->shell;
#endif // ENABLE_TRANSLATION

	if (!shell.empty())
		return shell.c_str();

	return "/bin/sh";
}

void
Connection::PrepareChildProcess(PreparedChildProcess &p,
				[[maybe_unused]] FdHolder &close_fds,
				[[maybe_unused]] SSH::Service service) const
{
#ifdef ENABLE_TRANSLATION
	if (translation) {
		const auto &options = GetExecuteOptions(service);
		PrepareChildProcess(p, close_fds, options);
	} else {
#endif // ENABLE_TRANSLATION
		p.uid_gid.effective_uid = uid;
		p.uid_gid.effective_gid = gid;

		if (!home_path.empty())
			p.ns.mount.home = home_path.c_str();
#ifdef ENABLE_TRANSLATION
	}
#endif // ENABLE_TRANSLATION
}

void
Connection::PostPrepareChildProcess([[maybe_unused]] PreparedChildProcess &p,
				    [[maybe_unused]] SSH::Service service) const noexcept
{
#ifdef ENABLE_TRANSLATION
	if (translation) {
		const auto &options = GetExecuteOptions(service);

		if (options.process_name != nullptr)
			p.SetProcessName(options.process_name);
	}
#endif // ENABLE_TRANSLATION
}

inline bool
Connection::ShouldLoadHomeAuthorizedKeys() const noexcept
{
#ifdef ENABLE_TRANSLATION
	if (translation && translation->response.no_home_authorized_keys)
		return false;
#endif // ENABLE_TRANSLATION

	return true;
}

inline Co::Task<const AuthorizedKeyOptions *>
Connection::FindHomeAuthorizedKey(std::span<const std::byte> blob) noexcept
{
	assert(ShouldLoadHomeAuthorizedKeys());

	if (!home_authorized_keys) {
		home_authorized_keys = std::make_unique<PublicKeySet>();

		const auto fd = co_await OpenInHome(".ssh/authorized_keys");
		if (!fd.IsDefined())
			co_return nullptr;

		if (struct stat st;
		    fstat(fd.Get(), &st) < 0 ||
		    !S_ISREG(st.st_mode) ||
		    st.st_size > (off_t)MAX_PUBLIC_KEYS_TEXT_FILE_SIZE)
			co_return nullptr;

		try {
			LoadPublicKeysTextFile(*home_authorized_keys, fd);
		} catch (...) {
			// TODO log error?
		}
	}

	assert(home_authorized_keys);

	co_return home_authorized_keys->Find(blob);
}

inline Co::Task<bool>
Connection::IsAcceptedPublicKey(std::span<const std::byte> public_key_blob) noexcept
{
#ifdef ENABLE_TRANSLATION
	if (translation && translation->response.authorized_keys != nullptr) {
		if (auto options =
		    PublicKeysTextFileContains(translation->response.authorized_keys,
					       public_key_blob)) {
			authorized_key_options = std::move(*options);
			co_return true;
		}
	}
#endif // ENABLE_TRANSLATION

	if (const auto *options = instance.GetGlobalAuthorizedKeys().Find(public_key_blob)) {
		authorized_key_options = *options;
		co_return true;
	}

	if (ShouldLoadHomeAuthorizedKeys()) {
		if (auto options = co_await FindHomeAuthorizedKey(public_key_blob)) {
			authorized_key_options = *options;
			co_return true;
		}
	}

	co_return false;
}

inline bool
Connection::IsAcceptedHostPublicKey(std::span<const std::byte> public_key_blob) noexcept
{
	if (const auto *options = listener.GetAuthorizedHostKeys().Find(public_key_blob)) {
		authorized_key_options = *options;
		return true;
	}

	return false;
}

class Connection::ResolveSocketChannelOperation final : Cancellable {
	Connection &connection;
	const SSH::ChannelInit init;
	Co::InvokeTask invoke_task;
	UniqueSocketDescriptor socket;

public:
	ResolveSocketChannelOperation(Connection &_connection,
				      SSH::ChannelInit _init) noexcept
		:connection(_connection), init(_init) {}

	void Start(std::string_view host, unsigned port,
		   CancellablePointer &caller_cancel_ptr) noexcept {
		caller_cancel_ptr = *this;

		/* copy the host because the coroutine might outlive
		   the path parameter */
		invoke_task = Start(std::string{host}, port);

		invoke_task.Start(BIND_THIS_METHOD(OnCompletion));
	}

private:
	Co::InvokeTask Start(std::string host, unsigned port) {
		socket = co_await ResolveConnectTCP(connection, host, port);
	}

	void OnCompletion(std::exception_ptr &&error) noexcept {
		if (error) {
			// TODO log error?
			connection.channels->AsyncChannelOpenFailure(init,
								     SSH::ChannelOpenFailureReasonCode::CONNECT_FAILED,
								     GetFullMessage(std::move(error)));
			delete this;
		} else {
			auto &_channels = *connection.channels;
			auto *channel = new SocketChannel(_channels, init, std::move(socket));
			delete this;
			_channels.AsyncChannelOpenSuccess(*channel);
		}
	}

	// virtual methods from class Cancellable
	virtual void Cancel() noexcept override {
		delete this;
	}
};

class Connection::LocalConnectSocketChannelOperation final : Cancellable {
	Connection &connection;
	const SSH::ChannelInit init;
	Co::InvokeTask invoke_task;
	UniqueSocketDescriptor socket;

public:
	LocalConnectSocketChannelOperation(Connection &_connection,
					   SSH::ChannelInit _init) noexcept
		:connection(_connection), init(_init) {}

	void Start(std::string_view path, CancellablePointer &caller_cancel_ptr) noexcept {
		caller_cancel_ptr = *this;

		/* copy the path because the coroutine might outlive
		   the path parameter */
		invoke_task = Start(std::string{path});

		invoke_task.Start(BIND_THIS_METHOD(OnCompletion));
	}

private:
	Co::InvokeTask Start(std::string path) {
		auto fd = co_await DelegateLocalConnect(connection, path);
		socket = UniqueSocketDescriptor{std::move(fd)};
	}

	void OnCompletion(std::exception_ptr &&error) noexcept {
		if (error) {
			// TODO log error?
			connection.channels->AsyncChannelOpenFailure(init,
								     SSH::ChannelOpenFailureReasonCode::CONNECT_FAILED,
								     GetFullMessage(std::move(error)));
			delete this;
		} else {
			auto &_channels = *connection.channels;
			auto *channel = new SocketChannel(_channels, init, std::move(socket));
			delete this;
			_channels.AsyncChannelOpenSuccess(*channel);
		}
	}

	// virtual methods from class Cancellable
	virtual void Cancel() noexcept override { // Cancellable
		delete this;
	}
};

std::unique_ptr<SSH::Channel>
Connection::CreateChannel(std::string_view channel_type,
			  SSH::ChannelInit init,
			  std::span<const std::byte> payload,
			  CancellablePointer &cancel_ptr)
{
	logger.Fmt(2, "ChannelOpen type={:?} local_channel={} peer_channel={}"sv,
		   channel_type, init.local_channel, init.peer_channel);

	if (channel_type == "session"sv) {
		if (no_more_sessions)
			throw ProtocolError{"Possible attack: attempt to open a session after additional sessions disabled"};

		return std::make_unique<SessionChannel>(*channels, init);
	} else if (channel_type == "direct-tcpip"sv) {
		if (!IsForwardingAllowed()) {
			throw SSH::ChannelSupport::ChannelOpenFailure{
				SSH::ChannelOpenFailureReasonCode::ADMINISTRATIVELY_PROHIBITED,
				"TCP forwarding not allowed",
			};
		}

		SSH::Deserializer d{payload};
		const auto connect_host = d.ReadString();
		const auto connect_port = d.ReadU32();
		const auto originator_ip = d.ReadString();
		const auto originator_port = d.ReadU32();
		d.ExpectEnd();

		logger.Fmt(3, "  connect={:?}:{} originator={:?}:{}"sv,
			   connect_host, connect_port,
			   originator_ip, originator_port);

		auto *operation = new ResolveSocketChannelOperation(*this, init);
		operation->Start(connect_host, connect_port, cancel_ptr);
		return {};
	} else if (channel_type == "direct-streamlocal@openssh.com") {
		if (!IsLocalForwardingAllowed()) {
			throw SSH::ChannelSupport::ChannelOpenFailure{
				SSH::ChannelOpenFailureReasonCode::ADMINISTRATIVELY_PROHIBITED,
				"Local forwarding not allowed",
			};
		}

		SSH::Deserializer d{payload};
		const auto socket_path = d.ReadString();
		// Ignore remaining "reserved" fields (string, u32):
		// https://cvsweb.openbsd.org/cgi-bin/cvsweb/src/usr.bin/ssh/PROTOCOL#rev1.30

		// We have to impersonate the user to have access to their container's file system,
		// which contains the socket.
		auto *operation = new LocalConnectSocketChannelOperation(*this, init);
		operation->Start(socket_path, cancel_ptr);
		return {};
	} else
		throw SSH::ChannelSupport::ChannelOpenFailure{
			SSH::ChannelOpenFailureReasonCode::UNKNOWN_CHANNEL_TYPE,
			"Unknown channel type"sv,
		};
}

void
Connection::OnUnsupportedService() noexcept
{
	++instance.counters.n_unsupported_service;
}

/**
 * Parse the method-specific fields of a "publickey" or "hostbased"
 * USERAUTH_REQUEST.  This is called before the user is looked up,
 * so a malformed request results in the same error regardless of
 * whether the user exists.
 *
 * Throws SSH::MalformedPacket on error.
 */
static void
CheckUserauthMethodFields(std::string_view method_name,
			  SSH::Deserializer d)
{
	if (method_name == "publickey"sv) {
		const bool with_signature = d.ReadBool();
		d.ReadString(); // public_key_algorithm
		d.ReadLengthEncoded(); // public_key_blob
		if (with_signature)
			d.ReadLengthEncoded(); // signature
		d.ExpectEnd();
	} else if (method_name == "hostbased"sv) {
		d.ReadString(); // public_key_algorithm
		d.ReadLengthEncoded(); // public_key_blob
		d.ReadString(); // client_host_name
		d.ReadString(); // client_user_name
		d.ReadLengthEncoded(); // signature
		d.ExpectEnd();
	}
}

static bool
IsValidUsername(std::string_view username) noexcept
{
	return username.size() <= 255 && CheckCharsNonEmpty(username, [](char ch){
		return IsAlphaNumericASCII(ch) || ch == '-' || ch == '_' || ch == '.' || ch == '@';
	});
}

Co::EagerInvokeTask
Connection::OnUserAuthRequest(AllocatedArray<std::byte> payload)
{
	assert(!IsAuthenticated());
	assert(user_auth);
	assert(!channels);
	assert(!outgoing);

	if (n_auth_requests++ >= MAX_AUTH_REQUESTS)
		throw Disconnect{
			SSH::DisconnectReasonCode::NO_MORE_AUTH_METHODS_AVAILABLE,
			"Too many authentication requests"sv,
		};

	if (!got_userauth_request) {
		/* this is the first USERAUTH_REQUEST - reschedule the
		   timeout with a longer duration */
		got_userauth_request = true;
		auth_timeout.Schedule(std::chrono::minutes{2});
	}

	/* this object aims to prevent timing-based guesses by
	   delaying all error responses until 100ms have elapsed since
	   the USERAUTH_REQUEST was received */
	Co::LazySleep fail_sleep{GetEventLoop(), std::chrono::milliseconds{100}};

	SSH::Deserializer d{payload};
	const auto to_be_signed_marker = d.Mark();
	const auto new_username = d.ReadString();
	const auto service_name = d.ReadString();
	const auto method_name = d.ReadString();
	CheckUserauthMethodFields(method_name, d);

	++instance.counters.n_userauth_received;

	logger.Fmt(1, "Userauth {:?} service={:?} method={:?}"sv,
		   new_username, service_name, method_name);

	if (const auto delay = accounting.GetDelay(); delay.count() > 0) {
		++instance.counters.n_tarpit;
		logger.Fmt(1, "Userauth tarpit {}s", ToFloatSeconds(delay));
		co_await Co::Sleep{GetEventLoop(), delay};
	}

	if (service_name != "ssh-connection"sv) {
		SendPacket(SSH::MakeUserauthFailure({}, false));
		co_return;
	}

	if (!IsValidUsername(new_username)) {
		accounting.UpdateTokenBucket(10);
		throw Disconnect{
			SSH::DisconnectReasonCode::ILLEGAL_USER_NAME,
			"Illegal user name"sv,
		};
	}

	if (first_username.empty())
		first_username.assign(new_username);
	else if (new_username != first_username)
		/* don't allow changing the user name; this prevents
		   probing many user names on one connection */
		throw Disconnect{
			SSH::DisconnectReasonCode::PROTOCOL_ERROR,
			"Change of user name not allowed"sv,
		};

	SSH::AuthMethods _auth_methods{
		.hostbased = !listener.GetAuthorizedHostKeys().empty(),
		.password = false,
	};

	std::string_view auth_methods = _auth_methods.ToString();

	Arch arch = Arch::NONE;
	std::span<const std::byte> sticky_source = AsBytes(new_username);

#ifdef ENABLE_TRANSLATION
	bool password_accepted = false;

	if (const char *translation_server = instance.GetTranslationServer()) {
		_auth_methods.password = true;
		auth_methods = _auth_methods.ToString();

		std::string_view password{};
		if (method_name == "password"sv) {
			const bool change_password = d.ReadBool();
			password = d.ReadString();
			d.ExpectEnd();

			if (change_password) {
				/* password change not implemented */
				++instance.counters.n_userauth_unsupported;
				SendPacket(SSH::MakeUserauthFailure(auth_methods, false));
				co_return;
			}

			if (password.empty()) {
				accounting.UpdateTokenBucket(10);
				++instance.counters.n_userauth_password_failed;
				SendPacket(SSH::MakeUserauthFailure(auth_methods, false));
				co_return;
			}

			accounting.UpdateTokenBucket(1);
		}

		const TranslateResponse &response = co_await LazyTranslate(translation_server,
									   new_username, password);

		if (response.status != HttpStatus{}) {
			accounting.UpdateTokenBucket(8);

			if (password.empty())
				++instance.counters.n_userauth_unknown_failed;
			else
				++instance.counters.n_userauth_password_failed;

			if (password.empty())
				LogFmt("Rejected auth for user {:?}{}{}"sv,
				       new_username,
				       response.message != nullptr ? ": "sv : ""sv,
				       response.message != nullptr ? response.message : "");
			else
				LogFmt("Failed password for user {:?}{}{}"sv,
				       new_username,
				       response.message != nullptr ? ": "sv : ""sv,
				       response.message != nullptr ? response.message : "");

			co_await fail_sleep;
			SendPacket(SSH::MakeUserauthFailure(auth_methods, false));
			co_return;
		}

		if (response.token != nullptr &&
		    StringIsEqual(response.token, "sftp-only")) {
			allow_exec = false;
			sftp_only = true;
		}

		if (response.execute_options == nullptr) {
			allow_exec = false;
			allow_sftp = translation->sftp_options != nullptr;
		}

		if (!password.empty())
			password_accepted = true;
		else if (response.no_password != nullptr) {
			password_accepted = true;

			if (StringIsEqual(response.no_password, "sftp")) {
				allow_exec = false;
				sftp_only = true;
			} else if (!StringIsEmpty(response.no_password))
				/* unrecognized NO_PASSWORD payload;
                                   we can't accept the password that
                                   way */
				password_accepted = false;
		}

		try {
			CheckTranslateResponse(response);
		} catch (...) {
			++instance.counters.n_translation_errors;
			logger(1, "Translation server error: ", std::current_exception());
			accounting.UpdateTokenBucket(2);
			throw Disconnect{
				SSH::DisconnectReasonCode::SERVICE_NOT_AVAILABLE,
				"Configuration server failed"sv,
			};
		}

		if (password_accepted)
			++instance.counters.n_userauth_password_accepted;

		arch = response.arch;

		if (response.site != nullptr)
			sticky_source = AsBytes(std::string_view{response.site});
	} else
#endif // ENABLE_TRANSLATION
	{
		const auto *pw = getpwnam(std::string{new_username}.c_str());
		if (pw == nullptr) {
			++instance.counters.n_userauth_unknown_failed;
			co_await fail_sleep;
			SendPacket(SSH::MakeUserauthFailure(auth_methods, false));
			co_return;
		}

		// TODO extended groups?
		uid = pw->pw_uid;
		gid = pw->pw_gid;
		home_path = pw->pw_dir;
		shell = pw->pw_shell;
	}

	if (method_name == "publickey"sv) {
		const bool with_signature = d.ReadBool();
		const auto public_key_algorithm = d.ReadString();
		const auto public_key_blob = d.ReadLengthEncoded();

		logger.Fmt(2, "  public_key_algorithm={:?}"sv,
			   public_key_algorithm);

		accounting.UpdateTokenBucket(0.2);

		if (!co_await IsAcceptedPublicKey(public_key_blob)) {
			++instance.counters.n_userauth_publickey_failed;
			co_await fail_sleep;
			SendPacket(SSH::MakeUserauthFailure(auth_methods, false));
			co_return;
		}

		std::unique_ptr<PublicKey> public_key;

		try {
			public_key = ParsePublicKeyBlob(public_key_blob);
		} catch (...) {
			++instance.counters.n_userauth_publickey_failed;
			++instance.counters.n_protocol_errors;
			LogFmt("Failed to parse the client's public key: {}",
			       std::current_exception());
			// TODO co_await fail_sleep;
			SendPacket(SSH::MakeUserauthFailure(auth_methods, false));
			co_return;
		}

		if (!with_signature) {
			d.ExpectEnd();

			SendPacket(SSH::MakeUserauthPkOk(public_key_algorithm,
							 public_key_blob));
			co_return;
		} else {
			const auto to_be_signed = d.Since(to_be_signed_marker);
			const auto signature = d.ReadLengthEncoded();
			d.ExpectEnd();

			try {
				SSH::Serializer s;
				s.WriteLengthEncoded(GetSessionId());
				s.WriteU8(static_cast<uint_least8_t>(SSH::MessageNumber::USERAUTH_REQUEST));
				s.WriteN(to_be_signed);

				if (!public_key->Verify(s.Finish(), signature)) {
					++instance.counters.n_userauth_publickey_failed;
					co_await fail_sleep;
					SendPacket(SSH::MakeUserauthFailure(auth_methods, false));
					co_return;
				}
			} catch (...) {
				++instance.counters.n_userauth_publickey_failed;
				LogFmt("Failed to verify the client's public key: {}",
				       std::current_exception());
				// TODO co_await fail_sleep;
				SendPacket(SSH::MakeUserauthFailure(auth_methods, false));
				co_return;
			}
		}

		++instance.counters.n_userauth_publickey_accepted;

		LogFmt("Accepted publickey for {:?}: {} {}"sv,
		       new_username,
		       public_key->GetType(), GetFingerprint(*public_key));
	} else if (method_name == "hostbased"sv) {
		// TODO only allow if explicitly enabled

		const auto public_key_algorithm = d.ReadString();
		const auto public_key_blob = d.ReadLengthEncoded();
		const auto client_host_name = d.ReadString();
		const auto client_user_name = d.ReadString();
		const auto to_be_signed = d.Since(to_be_signed_marker);
		const auto signature = d.ReadLengthEncoded();
		d.ExpectEnd();

		logger.Fmt(2, "  hostbased public_key_algorithm={:?} client_host_name={:?} client_user_name={:?}"sv,
			   public_key_algorithm, client_host_name, client_user_name);

		if (!IsAcceptedHostPublicKey(public_key_blob)) {
			accounting.UpdateTokenBucket(10);
			++instance.counters.n_userauth_hostbased_failed;
			co_await fail_sleep;
			SendPacket(SSH::MakeUserauthFailure(auth_methods, false));
			co_return;
		}

		std::unique_ptr<PublicKey> public_key;

		try {
			public_key = ParsePublicKeyBlob(public_key_blob);
		} catch (...) {
			++instance.counters.n_userauth_hostbased_failed;
			++instance.counters.n_protocol_errors;
			LogFmt("Failed to parse the client's host public key: {}",
			       std::current_exception());
			// TODO co_await fail_sleep;
			SendPacket(SSH::MakeUserauthFailure(auth_methods, false));
			co_return;
		}

		try {
			SSH::Serializer s;
			s.WriteLengthEncoded(GetSessionId());
			s.WriteU8(static_cast<uint_least8_t>(SSH::MessageNumber::USERAUTH_REQUEST));
			s.WriteN(to_be_signed);

			if (!public_key->Verify(s.Finish(), signature)) {
				++instance.counters.n_userauth_hostbased_failed;
				SendPacket(SSH::MakeUserauthFailure(auth_methods, false));
				co_return;
			}
		} catch (...) {
			++instance.counters.n_userauth_hostbased_failed;
			LogFmt("Failed to verify the client's public key: {}",
			       std::current_exception());
			// TODO co_await fail_sleep;
			SendPacket(SSH::MakeUserauthFailure(auth_methods, false));
			co_return;
		}

		if (listener.GetAcceptClientAddress()) {
			if (const auto [user_name, address] = Split(client_user_name, '@');
			    !user_name.empty() && !address.empty()) {
				try {
					static constexpr struct addrinfo hints = {
						.ai_flags = AI_NUMERICHOST|AI_NUMERICSERV,
						.ai_family = AF_UNSPEC,
						.ai_socktype = SOCK_STREAM,
					};

					peer_address = Resolve(std::string{address}.c_str(),
							       0, &hints).GetBest();

					LogFmt("Accepted client address {:?} from proxy"sv, address);

#ifdef ENABLE_POND
					if (listener.GetPondSocket().IsDefined())
						peer_host = HostToString(peer_address);
#endif

					logger = Logger{StringLoggerDomain{address}};
				} catch (...) {
					LogFmt("Failed to parse client address {:?}: {}"sv,
					       address, std::current_exception());
				}
			}
		}

		authenticated_hostbased = true;

		++instance.counters.n_userauth_hostbased_accepted;
		LogFmt("Accepted hostkey for {:?}: {} {}"sv,
		       new_username,
		       public_key->GetType(), GetFingerprint(*public_key));
#ifdef ENABLE_TRANSLATION
	} else if (password_accepted) {
		/* the password was successfully verified by the
		   translation server */
		LogFmt("Accepted password for {:?}"sv,
		       new_username);
#endif // ENABLE_TRANSLATION
	} else {
		const bool is_none = method_name == "none"sv;
		if (!is_none)
			++instance.counters.n_userauth_unsupported_failed;
		accounting.UpdateTokenBucket(is_none ? 0.1 : 5.0);
		co_await fail_sleep;
		SendPacket(SSH::MakeUserauthFailure(auth_methods, false));
		co_return;
	}

	username.assign(new_username);
	user_accounting = instance.GetUserAccounting()[username];

	logger = Logger{fmt::format("{} user={:?}", logger.GetDomain(), username)};

	auth_timeout.Cancel();

	SetAuthenticated();

	/* free the ~/.ssh/authorized_keys cache; we don't need it
	   anymore */
	home_authorized_keys.reset();

	if (const auto proxy_to = listener.GetProxyTo(arch, sticky_source);
	    !proxy_to.IsNull()) {
		LogFmt("Proxy to {}\n", proxy_to);

		/* no rekeying until the ProxyHandlers exist */
		RefuseRekey();

		auto s = co_await CoConnectSocket(GetEventLoop(), proxy_to, std::chrono::seconds{10});

		OutgoingConnectionHandler &handler = *this;
		outgoing = std::make_unique<OutgoingConnection>(GetEventLoop(),
								listener.GetProxyHostKeys(),
								std::move(s), handler);

		/* USERAUTH_SUCCESS will be sent later by
		   OnOutgoingUserauthSuccess() */
	} else {
		SendPacket(SSH::PacketSerializer{SSH::MessageNumber::USERAUTH_SUCCESS});

		global_requests = std::make_unique<SSH::GlobalRequestSupport>(*this, *this);
		channels = std::make_unique<SSH::ChannelSupport>(*this, *this);
	}
}

void
Connection::OnUserAuthCompletion() noexcept
{
	assert(user_auth);
	user_auth.reset();
}

Co::EagerTask<bool>
Connection::HandleGlobalRequest(std::string_view request_name,
				std::span<const std::byte> request_specific_data)
{
	logger.Fmt(2, "GlobalRequest name={:?}"sv, request_name);

	if (request_name == "tcpip-forward"sv) {
		if (!IsBindingAllowed())
			co_return false;

		if (socket_forward_listeners.size() >= MAX_SOCKET_FORWARD_LISTENERS)
			co_return false;

		SSH::Deserializer d{request_specific_data};
		/* copy the string because the co_await will
		   invalidate the request_specific_data buffer */
		std::string bind_address{d.ReadString()};
		const auto bind_port = d.ReadU32();
		d.ExpectEnd();

		logger.Fmt(3, "  bind={:?}:{}"sv, bind_address, bind_port);

		// TODO support special strings according to RFC 4254 7.1
		// TODO support bind_port==0 (REQUEST_SUCCESS contains port number)

		try {
			auto s = co_await ResolveBindTCP(*this, bind_address, bind_port);
			if (!s.Listen(16))
				throw MakeSocketError("listen() failed");

			auto *l = new SocketForwardListener(*this, std::move(bind_address),
							    bind_port, std::move(s));
			socket_forward_listeners.push_back(*l);
			co_return true;
		} catch (...) {
			logger.Fmt(2, "tcpip-forward {:?}:{} failed: {}",
				   bind_address, bind_port, std::current_exception());
			co_return false;
		}
	} else if (request_name == "cancel-tcpip-forward"sv) {
		SSH::Deserializer d{request_specific_data};
		const auto bind_address = d.ReadString();
		const auto bind_port = d.ReadU32();
		d.ExpectEnd();

		co_return socket_forward_listeners.remove_and_dispose_if([bind_address, bind_port](const auto &l){
			return l.IsBindAddress(bind_address, bind_port);
		}, DeleteDisposer{}) > 0;
	} else if (request_name == "keepalive@openssh.com"sv) {
		co_return true;
	} else if (request_name == "no-more-sessions@openssh.com"sv) {
		no_more_sessions = true;
		co_return true;
	} else if (request_name == AUTHORIZED_KEY_OPTIONS_REQUEST) {
		/* only a proxy (which is trusted because its host key
		   is listed in "authorized_host_key_file") may
		   declare the "authorized_keys" options of the real
		   client; everybody else (including the real client
		   whose packets are forwarded by that proxy) must not
		   be able to tamper with them */
		if (!authenticated_hostbased)
			co_return false;

		/* the proxy sends this request exactly once, before
		   forwarding any packet of the real client; refuse
		   all further requests, which may have been sent by
		   the real client, to prevent changing the options
		   while a session is being set up */
		authenticated_hostbased = false;

		SSH::Deserializer d{request_specific_data};
		auto options = DeserializeAuthorizedKeyOptions(d);

		/* Restrict() applies only additional restrictions, so
		   even a repeated (or forwarded) request can never
		   lift a restriction that is already in effect */
		if (!authorized_key_options.Restrict(std::move(options)))
			co_return false;

		co_return true;
	} else
		co_return false;
}

void
Connection::OnEncrypted()
{
	SSH::Connection::OnEncrypted();

	SSH::UserAuthServerHandler &user_auth_server_handler = *this;
	user_auth = std::make_unique<SSH::UserAuthServer>(*this, user_auth_server_handler);
}

void
Connection::OnDisconnecting(SSH::DisconnectReasonCode reason_code,
			    std::string_view msg) noexcept
{
	SSH::Connection::OnDisconnecting(reason_code, msg);

	/* some manual shutdown just in case the Destroy() is
           postponed */
	auth_timeout.Cancel();
	socket_forward_listeners.clear_and_dispose(DeleteDisposer{});

	outgoing.reset();
	proxy_handlers.reset();
	user_auth.reset();

	if (log_disconnect) {
		log_disconnect = false;
		LogFmt("Disconnecting: {}", msg);
	}

	using C = SSH::DisconnectReasonCode;
	switch (reason_code) {
	case C::PROTOCOL_ERROR:
	case C::KEY_EXCHANGE_FAILED:
	case C::MAC_ERROR:
	case C::COMPRESSION_ERROR:
	case C::ILLEGAL_USER_NAME:
	case C::PROTOCOL_VERSION_NOT_SUPPORTED:
		++instance.counters.n_protocol_errors;
		break;

	case C::TOO_MANY_CONNECTIONS:
	case C::HOST_NOT_ALLOWED_TO_CONNECT:
		++instance.counters.n_rejected_connections;
		break;

	case C::RESERVED:
	case C::SERVICE_NOT_AVAILABLE:
	case C::HOST_KEY_NOT_VERIFIABLE:
	case C::CONNECTION_LOST:
	case C::BY_APPLICATION:
	case C::AUTH_CANCELLED_BY_USER:
	case C::NO_MORE_AUTH_METHODS_AVAILABLE:
		break;
	}
}

void
Connection::OnDisconnected([[maybe_unused]] SSH::DisconnectReasonCode reason_code,
			   std::string_view msg) noexcept
{
	if (log_disconnect) {
		log_disconnect = false;
		LogFmt("Client disconnected: {}", msg);
	}
}

void
Connection::OnBufferedError(std::exception_ptr e) noexcept
{
	logger(1, e);
	SSH::Connection::OnBufferedError(std::move(e));
}

void
Connection::OnAuthTimeout() noexcept
{
	if (log_disconnect) {
		log_disconnect = false;
		logger(1, "Authentication timeout");
	}

	++instance.counters.n_userauth_timeouts;
	DoDisconnect(SSH::DisconnectReasonCode::CONNECTION_LOST,
		     "Timeout"sv);
}

void
Connection::Dispose([[maybe_unused]] SSH::Connection *connection) noexcept
{
	assert(outgoing);
	assert(connection == outgoing.get());

	proxy_handlers.reset();
	outgoing.reset();

	// TODO
	DoDisconnect(SSH::DisconnectReasonCode::CONNECTION_LOST,
		     "Disconnected"sv);
}

void
Connection::OnOutgoingError(std::exception_ptr &&error) noexcept
{
	proxy_handlers.reset();
	outgoing.reset();

	LogFmt("Error on outgoing connection: {}"sv, std::move(error));

	// TODO
	DoDisconnect(SSH::DisconnectReasonCode::CONNECTION_LOST,
		     "Error"sv);
}

void
Connection::OnOutgoingUserauthService()
{
	assert(outgoing);

	const auto [key, algorithm] = listener.GetHostKeys().Choose("ssh-ed25519"sv); // TODO
	if (key == nullptr)
		throw std::runtime_error{"No host key"};

	// TODO
	const std::string_view client_host_name = "localhost"sv;

	std::string_view client_user_name = "unknown"sv;

	char user_buffer[1_KiB];
	if (listener.GetSendClientAddress() && GetPeerAddress().IsInet()) {
		/* send only IP addresses; the address of a local
		   socket client is chosen by the client */
		std::span<char> w = user_buffer;

		const std::string_view prefix = "unknown@"sv;
		std::copy(prefix.begin(), prefix.end(), w.begin());
		w = w.subspan(prefix.size());

		if (ToString(w, GetPeerAddress()))
			client_user_name = user_buffer;
	}

	outgoing->SendUserauthRequestHostbased(username, *key, algorithm,
					       client_host_name, client_user_name);
}

inline void
Connection::SendAuthorizedKeyOptions()
{
	assert(outgoing);

	auto s = SSH::MakeGlobalRequest(AUTHORIZED_KEY_OPTIONS_REQUEST, false);
	SerializeAuthorizedKeyOptions(s, authorized_key_options);
	outgoing->SendPacket(std::move(s));
}

void
Connection::OnOutgoingUserauthSuccess()
{
	assert(!user_auth);
	assert(!channels);
	assert(outgoing);

	/* transport the "authorized_keys" options of the real client
	   to the target; this happens before the proxy handlers are
	   created, so this is guaranteed to reach the target before
	   any packet of the (untrusted) real client */
	if (!authenticated_hostbased)
		SendAuthorizedKeyOptions();

	AllowRekey();
	proxy_handlers = std::make_unique<ProxyHandlers>(*this, *outgoing);

	SendPacket(SSH::PacketSerializer{SSH::MessageNumber::USERAUTH_SUCCESS});
}

void
Connection::OnOutgoingUserauthFailure()
{
	assert(outgoing);

	proxy_handlers.reset();
	outgoing.reset();

	// TODO
	DoDisconnect(SSH::DisconnectReasonCode::CONNECTION_LOST,
		     "Proxy auth failed"sv);
	throw Destroyed{};
}

void
Connection::OnOutgoingDisconnecting([[maybe_unused]] SSH::DisconnectReasonCode reason_code,
				    std::string_view msg) noexcept
{
	if (log_disconnect) {
		log_disconnect = false;
		logger.Fmt(1, "Disconnecting outgoing: {}", msg);
	}

	/* don't forward any more packets to the dying outgoing
	   connection */
	proxy_handlers.reset();
}

void
Connection::OnOutgoingDisconnected([[maybe_unused]] SSH::DisconnectReasonCode reason_code,
				   std::string_view msg) noexcept
{
	if (log_disconnect) {
		log_disconnect = false;
		logger.Fmt(1, "Outgoing server disconnected: {}", msg);
	}
}
