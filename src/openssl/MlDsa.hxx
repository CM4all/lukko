// SPDX-License-Identifier: BSD-2-Clause
// Copyright CM4all GmbH
// author: Max Kellermann <max.kellermann@ionos.com>

#pragma once

#include "lib/openssl/UniqueEVP.hxx"

#include <cstddef>
#include <span>
#include <string_view>

/**
 * The size of an ML-DSA seed (FIPS 204 "xi").
 */
static constexpr std::size_t MLDSA_SEED_SIZE = 32;

/**
 * Construct an ML-DSA key pair from a seed.
 *
 * Throws on error.
 *
 * @param name the OpenSSL algorithm name, e.g. "ML-DSA-44"
 */
UniqueEVP_PKEY
MlDsaFromSeed(const char *name,
	      std::span<const std::byte, MLDSA_SEED_SIZE> seed);

/**
 * Construct an ML-DSA public key.
 *
 * Throws on error.
 *
 * @param name the OpenSSL algorithm name, e.g. "ML-DSA-44"
 */
UniqueEVP_PKEY
MlDsaFromPublicKey(const char *name, std::span<const std::byte> public_key);

/**
 * Copy the encoded public key to the given buffer, which must have
 * exactly the right size.
 *
 * Throws on error.
 */
void
GetMlDsaPublicKey(std::span<std::byte> dest, const EVP_PKEY &key);

/**
 * Copy the seed to the given buffer.
 *
 * Throws on error.
 */
void
GetMlDsaSeed(std::span<std::byte, MLDSA_SEED_SIZE> dest, const EVP_PKEY &key);

/**
 * Create a (pure) ML-DSA signature.  The buffer must have exactly
 * the signature size.
 *
 * Throws on error.
 */
void
MlDsaSign(std::span<std::byte> dest, EVP_PKEY &key,
	  std::span<const std::byte> message, std::string_view context);

/**
 * Verify a (pure) ML-DSA signature.
 *
 * Throws on error.
 */
bool
MlDsaVerify(EVP_PKEY &key, std::span<const std::byte> message,
	    std::span<const std::byte> signature, std::string_view context);
