// SPDX-License-Identifier: BSD-2-Clause
// Copyright CM4all GmbH
// author: Max Kellermann <max.kellermann@ionos.com>

#pragma once

#include "config.h"

#include <string_view>

constexpr std::string_view all_public_key_algorithms =
	"ssh-ed25519"
#ifdef HAVE_LIBDECAF
	",ssh-ed448"
#endif
#ifdef HAVE_OPENSSL
	",ecdsa-sha2-nistp256"
#ifdef HAVE_LIBMD
	",ecdsa-sha2-nistp384"
#endif
	",rsa-sha2-256,rsa-sha2-512,ssh-rsa"
	",ssh-mldsa44-ed25519"
#ifdef HAVE_LIBMD
	",ssh-mldsa87-p384"
#endif
#endif // HAVE_OPENSSL
	;
