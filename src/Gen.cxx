// SPDX-License-Identifier: BSD-2-Clause
// Copyright CM4all GmbH
// author: Max Kellermann <max.kellermann@ionos.com>

/*
 * A simple SSH key generator, similar to ssh-keygen.
 */

#include "key/Ed25519Key.hxx"
#include "key/Export.hxx"
#include "memory/fb_pool.hxx"
#include "io/UniqueFileDescriptor.hxx"
#include "lib/fmt/SystemError.hxx"
#include "util/PrintException.hxx"
#include "util/SpanCast.hxx"
#include "util/StringAPI.hxx"
#include "config.h"

#ifdef HAVE_LIBDECAF
#include "key/Ed448Key.hxx"
#endif

#ifdef HAVE_OPENSSL
#include "key/ECDSAKey.hxx"
#include "key/RSAKey.hxx"
#include "key/MlDsa44Ed25519Key.hxx"

#ifdef HAVE_LIBMD
#include "key/MlDsa87P384Key.hxx"
#endif
#endif // HAVE_OPENSSL

#include <fmt/format.h>
#include <sodium/core.h>

#include <memory>
#include <stdexcept>
#include <string>

#include <fcntl.h> // for O_*
#include <stdlib.h>
#include <sysexits.h> // for EX_USAGE
#include <unistd.h> // for unlink()

using std::string_view_literals::operator""sv;

/**
 * @param type the key type name as used by ssh-keygen
 */
static std::unique_ptr<SecretKey>
GenerateKey(std::string_view type)
{
	if (type == "ed25519"sv)
		return std::make_unique<Ed25519Key>(Ed25519Key::Generate{});
#ifdef HAVE_LIBDECAF
	else if (type == "ed448"sv)
		return std::make_unique<Ed448Key>(Ed448Key::Generate{});
#endif
#ifdef HAVE_OPENSSL
	else if (type == "ecdsa"sv)
		return std::make_unique<ECDSAKey>(ECDSAKey::Generate{}, ecdsa_nistp256);
	else if (type == "rsa"sv)
		return std::make_unique<RSAKey>(RSAKey::Generate{});
	else if (type == "mldsa44-ed25519"sv)
		return std::make_unique<MlDsa44Ed25519Key>(MlDsa44Ed25519Key::Generate{});
#ifdef HAVE_LIBMD
	else if (type == "mldsa87-p384"sv)
		return std::make_unique<MlDsa87P384Key>(MlDsa87P384Key::Generate{});
#endif
#endif // HAVE_OPENSSL
	else
		throw std::invalid_argument{"Unsupported key type"};
}

/**
 * Create a new file; fails if it exists already.
 */
static void
CreateFile(const char *path, std::string_view contents, mode_t mode)
{
	UniqueFileDescriptor fd;
	if (!fd.Open(path, O_CREAT|O_EXCL|O_WRONLY, mode))
		throw FmtErrno("Failed to create {:?}", path);

	try {
		fd.FullWrite(AsBytes(contents));

		if (!fd.Close())
			throw FmtErrno("Failed to write {:?}", path);
	} catch (...) {
		unlink(path);
		throw;
	}
}

int
main(int argc, char **argv) noexcept
try {
	if (argc != 5 || !StringIsEqual(argv[1], "-t") ||
	    !StringIsEqual(argv[3], "-f")) {
		fmt::print(stderr, "Usage: cm4all-lukko-keygen -t TYPE -f FILE\n");
		return EX_USAGE;
	}

	const char *const type = argv[2];
	const char *const path = argv[4];
	const std::string public_path = fmt::format("{}.pub", path);

	if (sodium_init() < 0)
		throw std::runtime_error{"sodium_init() failed"};

	const ScopeFbPoolInit fb_pool_init;

	const auto key = GenerateKey(type);

	CreateFile(path, FormatOpenSSHPrivateKey(*key), 0600);

	try {
		CreateFile(public_path.c_str(), FormatOpenSSHPublicKey(*key), 0644);
	} catch (...) {
		unlink(path);
		throw;
	}

	return EXIT_SUCCESS;
} catch (...) {
	PrintException(std::current_exception());
	return EXIT_FAILURE;
}
