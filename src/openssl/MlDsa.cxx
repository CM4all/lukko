// SPDX-License-Identifier: BSD-2-Clause
// Copyright CM4all GmbH
// author: Max Kellermann <max.kellermann@ionos.com>

#include "MlDsa.hxx"
#include "lib/openssl/Error.hxx"

#include <openssl/core_names.h>
#include <openssl/params.h>

#include <array>
#include <cassert>
#include <memory>

UniqueEVP_PKEY
MlDsaFromSeed(const char *name,
	      std::span<const std::byte, MLDSA_SEED_SIZE> seed)
{
	const UniqueEVP_PKEY_CTX ctx{EVP_PKEY_CTX_new_from_name(nullptr, name, nullptr)};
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

UniqueEVP_PKEY
MlDsaFromPublicKey(const char *name, std::span<const std::byte> public_key)
{
	UniqueEVP_PKEY key{EVP_PKEY_new_raw_public_key_ex(nullptr, name, nullptr,
							  reinterpret_cast<const unsigned char *>(public_key.data()),
							  public_key.size())};
	if (!key)
		throw SslError{"EVP_PKEY_new_raw_public_key_ex() failed"};

	return key;
}

void
GetMlDsaPublicKey(std::span<std::byte> dest, const EVP_PKEY &key)
{
	std::size_t length;
	if (!EVP_PKEY_get_octet_string_param(&key, OSSL_PKEY_PARAM_PUB_KEY,
					     reinterpret_cast<unsigned char *>(dest.data()),
					     dest.size(), &length))
		throw SslError{"EVP_PKEY_get_octet_string_param() failed"};

	assert(length == dest.size());
}

void
GetMlDsaSeed(std::span<std::byte, MLDSA_SEED_SIZE> dest, const EVP_PKEY &key)
{
	std::size_t length;
	if (!EVP_PKEY_get_octet_string_param(&key, OSSL_PKEY_PARAM_ML_DSA_SEED,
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
FetchSignature(const EVP_PKEY &key)
{
	std::unique_ptr<EVP_SIGNATURE, EvpSignatureDeleter> signature{EVP_SIGNATURE_fetch(nullptr, EVP_PKEY_get0_type_name(&key), nullptr)};
	if (!signature)
		throw SslError{"EVP_SIGNATURE_fetch() failed"};

	return signature;
}

static UniqueEVP_PKEY_CTX
NewCtx(EVP_PKEY &key)
{
	UniqueEVP_PKEY_CTX ctx{EVP_PKEY_CTX_new_from_pkey(nullptr, &key, nullptr)};
	if (!ctx)
		throw SslError{"EVP_PKEY_CTX_new_from_pkey() failed"};

	return ctx;
}

static std::array<OSSL_PARAM, 2>
MakeParams(std::string_view context) noexcept
{
	return {
		OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
						  const_cast<char *>(context.data()),
						  context.size()),
		OSSL_PARAM_construct_end(),
	};
}

void
MlDsaSign(std::span<std::byte> dest, EVP_PKEY &key,
	  std::span<const std::byte> message, std::string_view context)
{
	const auto ctx = NewCtx(key);

	auto params = MakeParams(context);
	if (EVP_PKEY_sign_message_init(ctx.get(), FetchSignature(key).get(),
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

bool
MlDsaVerify(EVP_PKEY &key, std::span<const std::byte> message,
	    std::span<const std::byte> signature, std::string_view context)
{
	const auto ctx = NewCtx(key);

	auto params = MakeParams(context);
	if (EVP_PKEY_verify_message_init(ctx.get(), FetchSignature(key).get(),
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
