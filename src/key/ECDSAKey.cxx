// SPDX-License-Identifier: BSD-2-Clause
// Copyright CM4all GmbH
// author: Max Kellermann <max.kellermann@ionos.com>

#include "ECDSAKey.hxx"
#include "ssh/Serializer.hxx"
#include "ssh/Deserializer.hxx"
#include "openssl/SerializeEVP.hxx"
#include "openssl/Sign.hxx"
#include "openssl/Verify.hxx"
#include "lib/openssl/Key.hxx"

#include <openssl/core_names.h> // for OSSL_PKEY_PARAM_PRIV_KEY
#include <openssl/obj_mac.h>

#include <cassert>
#include <stdexcept>

using std::string_view_literals::operator""sv;

constinit const ECDSACurve ecdsa_nistp256{
	"ecdsa-sha2-nistp256"sv,
	"nistp256"sv,
	"P-256"sv,
	NID_X9_62_prime256v1,
	DigestAlgorithm::SHA256,
};

#ifdef HAVE_LIBMD

constinit const ECDSACurve ecdsa_nistp384{
	"ecdsa-sha2-nistp384"sv,
	"nistp384"sv,
	"P-384"sv,
	NID_secp384r1,
	DigestAlgorithm::SHA384,
};

#endif // HAVE_LIBMD

const ECDSACurve *
FindECDSACurve(std::string_view type) noexcept
{
	if (type == ecdsa_nistp256.type)
		return &ecdsa_nistp256;
#ifdef HAVE_LIBMD
	else if (type == ecdsa_nistp384.type)
		return &ecdsa_nistp384;
#endif
	else
		return nullptr;
}

ECDSAKey::ECDSAKey(Generate, const ECDSACurve &_curve)
	:curve(_curve), key(GenerateEcKey(curve.nid))
{
}

std::string_view
ECDSAKey::GetType() const noexcept
{
	return curve.type;
}

std::string_view
ECDSAKey::GetAlgorithms() const noexcept
{
	return curve.type;
}

void
ECDSAKey::SerializePublic(SSH::Serializer &s) const
{
	s.WriteString(GetType());
	s.WriteString(curve.identifier);

	const auto key_length = s.PrepareLength();
	SerializePublicKey(s, *key);
	s.CommitLength(key_length);
}

bool
ECDSAKey::Verify(std::span<const std::byte> message,
		 std::span<const std::byte> signature) const
{
	SSH::Deserializer d{signature};
	const auto algorithm = d.ReadString();
	if (algorithm != curve.type)
		throw std::invalid_argument{"Wrong algorithm"};

	signature = d.ReadLengthEncoded();
	return VerifyECDSA(*key, curve.digest, message, signature);
}

void
ECDSAKey::Sign(SSH::Serializer &s, std::span<const std::byte> src,
	       [[maybe_unused]] std::string_view algorithm) const
{
	assert(algorithm == curve.type);

	SignECDSA(s, *key, curve.digest, curve.type, src);
}

void
ECDSAKey::SerializeSecret(SSH::Serializer &s) const
{
	SerializePublic(s);
	SerializeBNParam(s, *key, OSSL_PKEY_PARAM_PRIV_KEY);
}
