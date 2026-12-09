// SPDX-License-Identifier: BSD-2-Clause
// Copyright CM4all GmbH
// author: Max Kellermann <max.kellermann@ionos.com>

#include "KexFactory.hxx"
#include "KexCurve25519.hxx"
#include "util/IterableSplitString.hxx"

#ifdef HAVE_LIBDECAF
#include "KexCurve448.hxx"
#endif

#ifdef HAVE_OPENSSL
#include "KexECDH.hxx"
#endif

using std::string_view_literals::operator""sv;

namespace SSH {

std::unique_ptr<Kex>
MakeKex(std::string_view algorithms, [[maybe_unused]] Role role)
{
	for (const std::string_view a : IterableSplitString(algorithms, ','))
		if (a == "curve25519-sha256"sv)
			return std::make_unique<Curve25519Kex>();
#ifdef HAVE_LIBDECAF
		else if (a == "curve448-sha512"sv)
			return std::make_unique<Curve448Kex>();
#endif
#ifdef HAVE_MLKEM768
		else if (a == "mlkem768x25519-sha256"sv)
			return std::make_unique<Mlkem768X25519Kex>(role);
#endif
#ifdef HAVE_OPENSSL
		else if (a == "ecdh-sha2-nistp256"sv)
			return std::make_unique<ECDHKex>();
#endif

	return {};
}

} // namespace SSH
