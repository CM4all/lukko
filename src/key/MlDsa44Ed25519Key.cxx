// SPDX-License-Identifier: BSD-2-Clause
// Copyright CM4all GmbH
// author: Max Kellermann <max.kellermann@ionos.com>

#include "MlDsa44Ed25519Key.hxx"
#include "ssh/Serializer.hxx"
#include "ssh/Deserializer.hxx"
#include "Composite.hxx"
#include "openssl/MlDsa.hxx"
#include "lib/openssl/Error.hxx"
#include "lib/sodium/SignEd25519.hxx"

#include <sodium/utils.h>

#include <algorithm>
#include <cassert>
#include <stdexcept>

using std::string_view_literals::operator""sv;

static constexpr char mldsa_name[] = "ML-DSA-44";
static constexpr std::size_t MLDSA_SIGNATURE_SIZE = 2420;
static constexpr std::size_t SIGNATURE_SIZE = MLDSA_SIGNATURE_SIZE + sizeof(Ed25519Signature);

static constexpr char composite_label[] = "COMPSIG-MLDSA44-Ed25519-SHA512";

MlDsa44Ed25519Key::MlDsa44Ed25519Key(Generate)
	:mldsa_key(EVP_PKEY_Q_keygen(nullptr, nullptr, mldsa_name))
{
	if (!mldsa_key)
		throw SslError{"EVP_PKEY_Q_keygen() failed"};

	GetMlDsaPublicKey(std::span{public_key}.first<MLDSA_PUBLIC_KEY_SIZE>(), *mldsa_key);

	crypto_sign_ed25519_keypair(std::span{public_key}.last<sizeof(Ed25519PublicKey)>(),
				    ed25519_secret_key);
}

MlDsa44Ed25519Key::MlDsa44Ed25519Key(std::span<const std::byte, SECRET_KEY_SIZE> secret_key)
	:mldsa_key(MlDsaFromSeed(mldsa_name, secret_key.first<MLDSA_SEED_SIZE>()))
{
	GetMlDsaPublicKey(std::span{public_key}.first<MLDSA_PUBLIC_KEY_SIZE>(), *mldsa_key);

	crypto_sign_ed25519_seed_keypair(std::span{public_key}.last<sizeof(Ed25519PublicKey)>(),
					 ed25519_secret_key,
					 secret_key.last<sizeof(Ed25519Seed)>());
}

MlDsa44Ed25519Key::MlDsa44Ed25519Key(std::span<const std::byte, PUBLIC_KEY_SIZE> _public_key)
	:ed25519_secret_key{},
	 mldsa_key(MlDsaFromPublicKey(mldsa_name, _public_key.first<MLDSA_PUBLIC_KEY_SIZE>()))
{
	std::ranges::copy(_public_key, public_key.begin());
}

MlDsa44Ed25519Key::~MlDsa44Ed25519Key() noexcept
{
	sodium_memzero(&ed25519_secret_key, sizeof(ed25519_secret_key));
}

std::string_view
MlDsa44Ed25519Key::GetType() const noexcept
{
	return "ssh-mldsa44-ed25519"sv;
}

std::string_view
MlDsa44Ed25519Key::GetAlgorithms() const noexcept
{
	return "ssh-mldsa44-ed25519"sv;
}

void
MlDsa44Ed25519Key::SerializePublic(SSH::Serializer &s) const
{
	s.WriteString(GetType());
	s.WriteLengthEncoded(public_key);
}

bool
MlDsa44Ed25519Key::Verify(std::span<const std::byte> message,
			  std::span<const std::byte> signature) const
{
	SSH::Deserializer d{signature};
	const auto algorithm = d.ReadString();
	if (algorithm != GetAlgorithms())
		throw std::invalid_argument{"Wrong algorithm"};

	signature = d.ReadLengthEncoded();
	if (signature.size() != SIGNATURE_SIZE)
		throw std::invalid_argument{"Malformed mldsa44-ed25519 signature"};

	const auto m_prime = MakeCompositeMPrime(composite_label, message);

	return MlDsaVerify(*mldsa_key, m_prime,
			   signature.first<MLDSA_SIGNATURE_SIZE>(),
			   composite_label) &&
		crypto_sign_ed25519_verify_detached(signature.last<sizeof(Ed25519Signature)>(),
						    m_prime,
						    std::span{public_key}.last<sizeof(Ed25519PublicKey)>()) == 0;
}

void
MlDsa44Ed25519Key::Sign(SSH::Serializer &s, std::span<const std::byte> src,
			std::string_view algorithm) const
{
	assert(algorithm == GetAlgorithms());

	const auto m_prime = MakeCompositeMPrime(composite_label, src);

	s.WriteString(algorithm);
	s.WriteU32(SIGNATURE_SIZE);

	const auto sig = s.BeginWriteN(SIGNATURE_SIZE);

	MlDsaSign(sig.first<MLDSA_SIGNATURE_SIZE>(), *mldsa_key, m_prime,
		  composite_label);

	crypto_sign_ed25519_detached(sig.last<sizeof(Ed25519Signature)>(),
				     m_prime, ed25519_secret_key);

	s.CommitWriteN(SIGNATURE_SIZE);
}

void
MlDsa44Ed25519Key::SerializeSecret(SSH::Serializer &s) const
{
	SerializePublic(s);

	s.WriteU32(SECRET_KEY_SIZE);
	GetMlDsaSeed(s.WriteN<MLDSA_SEED_SIZE>(), *mldsa_key);

	// the libsodium Ed25519 secret key begins with the seed
	s.WriteN(std::span{ed25519_secret_key}.first<sizeof(Ed25519Seed)>());
}
