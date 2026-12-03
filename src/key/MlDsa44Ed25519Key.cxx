// SPDX-License-Identifier: BSD-2-Clause
// Copyright CM4all GmbH
// author: Max Kellermann <max.kellermann@ionos.com>

#include "MlDsa44Ed25519Key.hxx"
#include "ssh/Serializer.hxx"
#include "ssh/Deserializer.hxx"
#include "lib/openssl/Error.hxx"
#include "lib/sodium/SHA512.hxx"
#include "util/SpanCast.hxx"

#include <openssl/core_names.h>
#include <openssl/params.h>

#include <sodium/crypto_sign_ed25519.h>
#include <sodium/utils.h>

#include <algorithm>
#include <cassert>
#include <stdexcept>

using std::string_view_literals::operator""sv;

static constexpr char mldsa_name[] = "ML-DSA-44";
static constexpr std::size_t MLDSA_SIGNATURE_SIZE = 2420;
static constexpr std::size_t SIGNATURE_SIZE = MLDSA_SIGNATURE_SIZE + crypto_sign_ed25519_BYTES;

static_assert(MlDsa44Ed25519Key::PUBLIC_KEY_SIZE == MlDsa44Ed25519Key::MLDSA_PUBLIC_KEY_SIZE + crypto_sign_ed25519_PUBLICKEYBYTES);
static_assert(MlDsa44Ed25519Key::SECRET_KEY_SIZE == MlDsa44Ed25519Key::MLDSA_SEED_SIZE + crypto_sign_ed25519_SEEDBYTES);

static constexpr std::string_view composite_prefix = "CompositeAlgorithmSignatures2025"sv;
static constexpr std::string_view composite_label = "COMPSIG-MLDSA44-Ed25519-SHA512"sv;

/**
 * The message representative M' which is signed by both component
 * algorithms.
 */
using MPrime = std::array<std::byte, composite_prefix.size() + composite_label.size() + 1 + crypto_hash_sha512_BYTES>;

[[gnu::pure]]
static MPrime
MakeMPrime(std::span<const std::byte> message) noexcept
{
	MPrime m_prime;
	auto o = std::ranges::copy(AsBytes(composite_prefix), m_prime.begin()).out;
	o = std::ranges::copy(AsBytes(composite_label), o).out;
	*o++ = std::byte{0}; // empty context
	o = std::ranges::copy(SHA512(message), o).out;
	assert(o == m_prime.end());
	return m_prime;
}

static UniqueEVP_PKEY
MlDsaFromSeed(std::span<const std::byte, MlDsa44Ed25519Key::MLDSA_SEED_SIZE> seed)
{
	const UniqueEVP_PKEY_CTX ctx{EVP_PKEY_CTX_new_from_name(nullptr, mldsa_name, nullptr)};
	if (!ctx)
		throw SslError{"EVP_PKEY_CTX_new_from_name() failed"};

	if (EVP_PKEY_fromdata_init(ctx.get()) <= 0)
		throw SslError{"EVP_PKEY_fromdata_init() failed"};

	OSSL_PARAM params[] = {
		OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_DSA_SEED,
						  const_cast<std::byte *>(seed.data()),
						  seed.size()),
		OSSL_PARAM_construct_end(),
	};

	EVP_PKEY *key = nullptr;
	if (EVP_PKEY_fromdata(ctx.get(), &key, EVP_PKEY_KEYPAIR, params) <= 0)
		throw SslError{"EVP_PKEY_fromdata() failed"};

	return UniqueEVP_PKEY{key};
}

static UniqueEVP_PKEY
MlDsaFromPublicKey(std::span<const std::byte, MlDsa44Ed25519Key::MLDSA_PUBLIC_KEY_SIZE> public_key)
{
	UniqueEVP_PKEY key{EVP_PKEY_new_raw_public_key_ex(nullptr, mldsa_name, nullptr,
							  reinterpret_cast<const unsigned char *>(public_key.data()),
							  public_key.size())};
	if (!key)
		throw SslError{"EVP_PKEY_new_raw_public_key_ex() failed"};

	return key;
}

static void
GetMlDsaPublicKey(std::span<std::byte, MlDsa44Ed25519Key::MLDSA_PUBLIC_KEY_SIZE> dest,
		  const EVP_PKEY &key)
{
	std::size_t length;
	if (!EVP_PKEY_get_octet_string_param(&key, OSSL_PKEY_PARAM_PUB_KEY,
					     reinterpret_cast<unsigned char *>(dest.data()),
					     dest.size(), &length))
		throw SslError{"EVP_PKEY_get_octet_string_param() failed"};

	assert(length == dest.size());
}

struct EvpSignatureDeleter {
	void operator()(EVP_SIGNATURE *signature) noexcept {
		EVP_SIGNATURE_free(signature);
	}
};

static std::unique_ptr<EVP_SIGNATURE, EvpSignatureDeleter>
FetchMlDsaSignature()
{
	std::unique_ptr<EVP_SIGNATURE, EvpSignatureDeleter> signature{EVP_SIGNATURE_fetch(nullptr, mldsa_name, nullptr)};
	if (!signature)
		throw SslError{"EVP_SIGNATURE_fetch() failed"};

	return signature;
}

static UniqueEVP_PKEY_CTX
NewMlDsaCtx(EVP_PKEY &key)
{
	UniqueEVP_PKEY_CTX ctx{EVP_PKEY_CTX_new_from_pkey(nullptr, &key, nullptr)};
	if (!ctx)
		throw SslError{"EVP_PKEY_CTX_new_from_pkey() failed"};

	return ctx;
}

static std::array<OSSL_PARAM, 2>
MakeMlDsaParams() noexcept
{
	return {
		OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
						  const_cast<char *>(composite_label.data()),
						  composite_label.size()),
		OSSL_PARAM_construct_end(),
	};
}

static void
MlDsaSign(std::span<std::byte, MLDSA_SIGNATURE_SIZE> dest,
	  EVP_PKEY &key, std::span<const std::byte> message)
{
	const auto ctx = NewMlDsaCtx(key);

	auto params = MakeMlDsaParams();
	if (EVP_PKEY_sign_message_init(ctx.get(), FetchMlDsaSignature().get(),
				       params.data()) <= 0)
		throw SslError{"EVP_PKEY_sign_message_init() failed"};

	std::size_t length = dest.size();
	if (EVP_PKEY_sign(ctx.get(),
			  reinterpret_cast<unsigned char *>(dest.data()), &length,
			  reinterpret_cast<const unsigned char *>(message.data()),
			  message.size()) <= 0)
		throw SslError{"EVP_PKEY_sign() failed"};

	assert(length == dest.size());
}

static bool
MlDsaVerify(EVP_PKEY &key, std::span<const std::byte> message,
	    std::span<const std::byte, MLDSA_SIGNATURE_SIZE> signature)
{
	const auto ctx = NewMlDsaCtx(key);

	auto params = MakeMlDsaParams();
	if (EVP_PKEY_verify_message_init(ctx.get(), FetchMlDsaSignature().get(),
					 params.data()) <= 0)
		throw SslError{"EVP_PKEY_verify_message_init() failed"};

	int result = EVP_PKEY_verify(ctx.get(),
				     reinterpret_cast<const unsigned char *>(signature.data()),
				     signature.size(),
				     reinterpret_cast<const unsigned char *>(message.data()),
				     message.size());
	if (result == 1)
		return true;
	else if (result == 0)
		return false;
	else
		throw SslError{"EVP_PKEY_verify() failed"};
}

MlDsa44Ed25519Key::MlDsa44Ed25519Key(Generate)
	:mldsa_key(EVP_PKEY_Q_keygen(nullptr, nullptr, mldsa_name))
{
	if (!mldsa_key)
		throw SslError{"EVP_PKEY_Q_keygen() failed"};

	GetMlDsaPublicKey(std::span{public_key}.first<MLDSA_PUBLIC_KEY_SIZE>(), *mldsa_key);

	crypto_sign_ed25519_keypair(reinterpret_cast<unsigned char *>(public_key.data() + MLDSA_PUBLIC_KEY_SIZE),
				    reinterpret_cast<unsigned char *>(ed25519_secret_key.data()));
}

MlDsa44Ed25519Key::MlDsa44Ed25519Key(std::span<const std::byte, SECRET_KEY_SIZE> secret_key)
	:mldsa_key(MlDsaFromSeed(secret_key.first<MLDSA_SEED_SIZE>()))
{
	GetMlDsaPublicKey(std::span{public_key}.first<MLDSA_PUBLIC_KEY_SIZE>(), *mldsa_key);

	crypto_sign_ed25519_seed_keypair(reinterpret_cast<unsigned char *>(public_key.data() + MLDSA_PUBLIC_KEY_SIZE),
					 reinterpret_cast<unsigned char *>(ed25519_secret_key.data()),
					 reinterpret_cast<const unsigned char *>(secret_key.data() + MLDSA_SEED_SIZE));
}

MlDsa44Ed25519Key::MlDsa44Ed25519Key(std::span<const std::byte, PUBLIC_KEY_SIZE> _public_key)
	:ed25519_secret_key{},
	 mldsa_key(MlDsaFromPublicKey(_public_key.first<MLDSA_PUBLIC_KEY_SIZE>()))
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

	const auto m_prime = MakeMPrime(message);

	return MlDsaVerify(*mldsa_key, m_prime,
			   signature.first<MLDSA_SIGNATURE_SIZE>()) &&
		crypto_sign_ed25519_verify_detached(reinterpret_cast<const unsigned char *>(signature.data() + MLDSA_SIGNATURE_SIZE),
						    reinterpret_cast<const unsigned char *>(m_prime.data()),
						    m_prime.size(),
						    reinterpret_cast<const unsigned char *>(public_key.data() + MLDSA_PUBLIC_KEY_SIZE)) == 0;
}

void
MlDsa44Ed25519Key::Sign(SSH::Serializer &s, std::span<const std::byte> src,
			std::string_view algorithm) const
{
	assert(algorithm == GetAlgorithms());

	const auto m_prime = MakeMPrime(src);

	s.WriteString(algorithm);
	s.WriteU32(SIGNATURE_SIZE);

	const auto sig = s.BeginWriteN(SIGNATURE_SIZE);

	MlDsaSign(sig.first<MLDSA_SIGNATURE_SIZE>(), *mldsa_key, m_prime);

	crypto_sign_ed25519_detached(reinterpret_cast<unsigned char *>(sig.data() + MLDSA_SIGNATURE_SIZE), nullptr,
				     reinterpret_cast<const unsigned char *>(m_prime.data()), m_prime.size(),
				     reinterpret_cast<const unsigned char *>(ed25519_secret_key.data()));

	s.CommitWriteN(SIGNATURE_SIZE);
}
