// SPDX-License-Identifier: BSD-2-Clause
// Copyright CM4all GmbH
// author: Max Kellermann <max.kellermann@ionos.com>

#include "MlDsa87P384Key.hxx"
#include "ECDSAKey.hxx"
#include "Composite.hxx"
#include "ssh/Serializer.hxx"
#include "ssh/Deserializer.hxx"
#include "openssl/SerializeEVP.hxx"
#include "openssl/Sign.hxx"
#include "openssl/Verify.hxx"
#include "lib/openssl/Key.hxx"

#include <openssl/core_names.h> // for OSSL_PKEY_PARAM_PRIV_KEY

#include <algorithm>
#include <cassert>
#include <stdexcept>

using std::string_view_literals::operator""sv;

static constexpr char mldsa_name[] = "ML-DSA-87";
static constexpr std::size_t MLDSA_SIGNATURE_SIZE = 4627;

static constexpr char composite_label[] = "COMPSIG-MLDSA87-ECDSA-P384-SHA512";

MlDsa87P384Key::MlDsa87P384Key(Generate)
	:mldsa_key(GenerateMlDsaKey(EVP_PKEY_ML_DSA_87)),
	 ecdsa_key(GenerateEcKey(ecdsa_nistp384.nid))
{
	GetMlDsaPublicKey(mldsa_public_key, *mldsa_key);
}

MlDsa87P384Key::MlDsa87P384Key(std::span<const std::byte, MLDSA_SEED_SIZE> mldsa_seed,
			       UniqueEVP_PKEY &&_ecdsa_key)
	:mldsa_key(MlDsaFromSeed(mldsa_name, mldsa_seed)),
	 ecdsa_key(std::move(_ecdsa_key))
{
	GetMlDsaPublicKey(mldsa_public_key, *mldsa_key);
}

MlDsa87P384Key::MlDsa87P384Key(std::span<const std::byte, MLDSA_PUBLIC_KEY_SIZE> _mldsa_public_key,
			       UniqueEVP_PKEY &&_ecdsa_key)
	:mldsa_key(MlDsaFromPublicKey(mldsa_name, _mldsa_public_key)),
	 ecdsa_key(std::move(_ecdsa_key))
{
	std::ranges::copy(_mldsa_public_key, mldsa_public_key.begin());
}

std::string_view
MlDsa87P384Key::GetType() const noexcept
{
	return "ssh-mldsa87-p384"sv;
}

std::string_view
MlDsa87P384Key::GetAlgorithms() const noexcept
{
	return "ssh-mldsa87-p384"sv;
}

void
MlDsa87P384Key::SerializePublic(SSH::Serializer &s) const
{
	s.WriteString(GetType());

	const auto blob_length = s.PrepareLength();
	s.WriteN(mldsa_public_key);

	const auto q_length = s.PrepareLength();
	SerializePublicKey(s, *ecdsa_key);
	s.CommitLength(q_length);

	s.CommitLength(blob_length);
}

bool
MlDsa87P384Key::Verify(std::span<const std::byte> message,
		       std::span<const std::byte> signature) const
{
	SSH::Deserializer d{signature};
	const auto algorithm = d.ReadString();
	if (algorithm != GetAlgorithms())
		throw std::invalid_argument{"Wrong algorithm"};

	signature = d.ReadLengthEncoded();
	if (signature.size() < MLDSA_SIGNATURE_SIZE)
		throw std::invalid_argument{"Malformed mldsa87-p384 signature"};

	const auto m_prime = MakeCompositeMPrime(composite_label, message);

	return MlDsaVerify(*mldsa_key, m_prime,
			   signature.first<MLDSA_SIGNATURE_SIZE>(),
			   composite_label) &&
		VerifyECDSA(*ecdsa_key, DigestAlgorithm::SHA384, m_prime,
			    signature.subspan(MLDSA_SIGNATURE_SIZE));
}

void
MlDsa87P384Key::Sign(SSH::Serializer &s, std::span<const std::byte> src,
		     std::string_view algorithm) const
{
	assert(algorithm == GetAlgorithms());

	const auto m_prime = MakeCompositeMPrime(composite_label, src);

	s.WriteString(algorithm);

	const auto signature_length = s.PrepareLength();
	MlDsaSign(s.WriteN<MLDSA_SIGNATURE_SIZE>(), *mldsa_key, m_prime,
		  composite_label);
	SignECDSARaw(s, *ecdsa_key, DigestAlgorithm::SHA384, m_prime);
	s.CommitLength(signature_length);
}

void
MlDsa87P384Key::SerializeSecret(SSH::Serializer &s) const
{
	SerializePublic(s);

	const auto secret_length = s.PrepareLength();
	GetMlDsaSeed(s.WriteN<MLDSA_SEED_SIZE>(), *mldsa_key);
	SerializeBNParam(s, *ecdsa_key, OSSL_PKEY_PARAM_PRIV_KEY);
	s.CommitLength(secret_length);
}
