// SPDX-License-Identifier: BSD-2-Clause
// Copyright CM4all GmbH
// author: Max Kellermann <max.kellermann@ionos.com>

#pragma once

#include "KexEnums.hxx"
#include "KexMlkem768X25519.hxx" // for HAVE_MLKEM768
#include "config.h"

#include <memory>
#include <string_view>

namespace SSH {

class Kex;

static constexpr std::string_view all_server_kex_algorithms =
#ifdef HAVE_MLKEM768
	"mlkem768x25519-sha256,"
#endif
	"curve25519-sha256"
#ifdef HAVE_LIBDECAF
	",curve448-sha512"
#endif
#ifdef HAVE_OPENSSL
	",ecdh-sha2-nistp256"
#endif
	",kex-strict-s-v00@openssh.com";

static constexpr std::string_view all_client_kex_algorithms =
#ifdef HAVE_MLKEM768
	"mlkem768x25519-sha256,"
#endif
	"curve25519-sha256"
#ifdef HAVE_LIBDECAF
	",curve448-sha512"
#endif
#ifdef HAVE_OPENSSL
	",ecdh-sha2-nistp256"
#endif
	",kex-strict-c-v00@openssh.com";

/**
 * Returns nullptr if #algorithms contains no supported algorithm.
 *
 * Throws on error.
 */
std::unique_ptr<Kex>
MakeKex(std::string_view algorithms, Role role);

} // namespace SSH
