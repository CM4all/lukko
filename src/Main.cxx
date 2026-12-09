// SPDX-License-Identifier: BSD-2-Clause
// Copyright CM4all GmbH
// author: Max Kellermann <max.kellermann@ionos.com>

#include "Instance.hxx"
#include "CommandLine.hxx"
#include "Config.hxx"
#include "DebugMode.hxx"
#include "key/Ed25519Key.hxx"
#include "key/LoadFile.hxx"
#include "key/TextFile.hxx"
#include "memory/fb_pool.hxx"
#include "memory/SlicePool.hxx"
#include "spawn/Launch.hxx"
#include "thread/Pool.hxx"
#include "system/Error.hxx"
#include "system/ProcessName.hxx"
#include "system/SetupProcess.hxx"
#include "net/SocketConfig.hxx"
#include "net/UniqueSocketDescriptor.hxx"
#include "net/IPv6Address.hxx"
#include "io/UniqueFileDescriptor.hxx"
#include "util/PrintException.hxx"
#include "config.h"

#if defined(HAVE_LIBSYSTEMD) || defined(HAVE_AVAHI)
#include "lib/dbus/Init.hxx"
#include "lib/dbus/Connection.hxx"
#endif

#ifdef HAVE_AVAHI
#include "lib/avahi/Service.hxx"
#endif

#ifdef HAVE_LIBCAP
#include "lib/cap/Glue.hxx"
#include "lib/cap/State.hxx"
#endif // HAVE_LIBCAP

#ifdef HAVE_LIBSYSTEMD
#include <systemd/sd-daemon.h>
#endif

#ifdef HAVE_OPENSSL
#include "key/ECDSAKey.hxx"
#include "key/RSAKey.hxx"
#endif // HAVE_OPENSSL

#include <sodium/core.h>

#include <filesystem>
#include <stdexcept>

#include <stdlib.h>
#include <sysexits.h> // for EX_*

using std::string_view_literals::operator""sv;

static std::unique_ptr<SecretKey>
LoadOptionalKeyFile(const char *path)
{
	UniqueFileDescriptor fd;
	if (!fd.OpenReadOnly(path)) {
		if (const int e = errno; e != ENOENT)
			throw MakeErrno("Failed to open file");

		return {};
	}

	return LoadKeyFile(fd);
}

static SecretKeyList
LoadHostKeys(const std::filesystem::path &config_directory)
{
	SecretKeyList keys;

	static constexpr std::string_view host_key_filenames[] = {
		"host_ed25519_key"sv,
#ifdef HAVE_LIBDECAF
		"host_ed448_key"sv,
#endif
#ifdef HAVE_OPENSSL
		"host_ecdsa_key"sv,
		"host_rsa_key"sv,
		"host_mldsa44_ed25519_key"sv,
#ifdef HAVE_LIBMD
		"host_mldsa87_p384_key"sv,
#endif
#endif
	};

	for (const std::string_view filename : host_key_filenames)
		if (auto key = LoadOptionalKeyFile((config_directory / filename).c_str()))
			keys.Add(std::move(key));

	if (keys.empty())
		throw std::runtime_error{"No host keys found"};

	return keys;
}

static PublicKeySet
LoadGlobalAuthorizedKeys(const std::filesystem::path &config_directory)
{
	PublicKeySet keys;

	UniqueFileDescriptor fd;
	if (fd.OpenReadOnly((config_directory / "authorized_keys"sv).c_str()))
		LoadPublicKeysTextFile(keys, fd);

	return keys;
}

int
main(int argc, char **argv) noexcept
try {
	if (sodium_init() < 0)
		throw std::runtime_error{"sodium_init() failed"};

	const auto cmdline = ParseCommandLine(argc, argv);

	InitProcessName(argc, argv);

#ifndef NDEBUG
	/* also checking $SYSTEMD_EXEC_PID to see if we were launched
	   by systemd, because if we are running in a container, it
	   may not have CAP_SYS_ADMIN */
	debug_mode =
#ifdef HAVE_LIBCAP
		!IsSysAdmin() &&
#endif
		getenv("SYSTEMD_EXEC_PID") == nullptr;
#endif

	Config config;

	try {
		LoadConfigFile(config, cmdline.config_path);

		config.Check();
	} catch (...) {
		PrintException(std::current_exception());
		return EX_CONFIG;
	}

	SetupProcess();

#if defined(HAVE_LIBSYSTEMD) || defined(HAVE_AVAHI)
	const ODBus::ScopeInit dbus_init;
	if (config.UsesDBus())
		dbus_connection_set_exit_on_disconnect(ODBus::Connection::GetSystem(),
						       false);
#endif

	auto spawner = LaunchSpawnServer(config.spawn, nullptr);

	const ScopeFbPoolInit fb_pool_init;
	if (config.populate_io_buffers)
		fb_pool_get().Populate();

	Instance instance{
		config,
		LoadHostKeys(std::filesystem::path{cmdline.config_path}.parent_path()),
		LoadGlobalAuthorizedKeys(std::filesystem::path{cmdline.config_path}.parent_path()),
		std::move(spawner.socket),
		spawner.cgroup.IsDefined(),
	};

	spawner = {}; // close the pidfd

	for (const auto &i : config.listeners)
		instance.AddListener(i);

#ifdef HAVE_LIBCAP
	/* drop all capabilities, we don't need them anymore */
	CapabilityState::Empty().Install();
#endif // HAVE_LIBCAP

	instance.ReloadState();

#ifdef HAVE_LIBSYSTEMD
	/* tell systemd we're ready */
	sd_notify(0, "READY=1");
#endif

	/* main loop */
	instance.Run();

	thread_pool_deinit();

	return EXIT_SUCCESS;
} catch (...) {
	PrintException(std::current_exception());
	return EXIT_FAILURE;
}
