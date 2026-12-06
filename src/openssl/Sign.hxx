// SPDX-License-Identifier: BSD-2-Clause
// Copyright CM4all GmbH
// author: Max Kellermann <max.kellermann@ionos.com>

#pragma once

#include "Digest.hxx"

#include <openssl/evp.h>

#include <cstddef>
#include <span>
#include <string_view>

namespace SSH { class Serializer; }

void
SignGeneric(SSH::Serializer &s,
	    EVP_PKEY &key, DigestAlgorithm hash_alg,
	    std::string_view signature_type,
	    std::span<const std::byte> src);

/**
 * Write only the two mpints "r" and "s" of an ECDSA signature.
 */
void
SignECDSARaw(SSH::Serializer &s,
	     EVP_PKEY &key, DigestAlgorithm hash_alg,
	     std::span<const std::byte> src);

void
SignECDSA(SSH::Serializer &s,
	  EVP_PKEY &key, DigestAlgorithm hash_alg,
	  std::string_view signature_type,
	  std::span<const std::byte> src);
