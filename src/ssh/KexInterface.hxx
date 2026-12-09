// SPDX-License-Identifier: BSD-2-Clause
// Copyright CM4all GmbH
// author: Max Kellermann <max.kellermann@ionos.com>

#pragma once

#include "Digest.hxx"

#include <cstddef>
#include <span>

namespace SSH {

class Serializer;

class Kex {
public:
	virtual ~Kex() noexcept = default;

	/**
	 * The hash algorithm used for the exchange hash and for
	 * deriving keys.
	 */
	[[gnu::pure]]
	virtual DigestAlgorithm GetHashAlgorithm() const noexcept = 0;

	virtual void SerializeEphemeralPublicKey(Serializer &s) const = 0;
	virtual void GenerateSharedSecret(std::span<const std::byte> client_ephemeral_public_key,
					  Serializer &s) = 0;
};

} // namespace SSH
