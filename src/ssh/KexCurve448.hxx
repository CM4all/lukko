// SPDX-License-Identifier: BSD-2-Clause
// Copyright CM4all GmbH
// author: Max Kellermann <max.kellermann@ionos.com>

#pragma once

#include "KexInterface.hxx"

#include <decaf/point_448.h>

#include <array>

namespace SSH {

/**
 * Key exchange method "curve448-sha512" (using libdecaf).
 *
 * @see RFC 8731
 */
class Curve448Kex final : public Kex {
	std::array<std::byte, DECAF_X448_PRIVATE_BYTES> secret_key;

public:
	Curve448Kex();
	~Curve448Kex() noexcept override;

	DigestAlgorithm GetHashAlgorithm() const noexcept override {
		return DigestAlgorithm::SHA512;
	}

	void SerializeEphemeralPublicKey(Serializer &s) const override;
	void GenerateSharedSecret(std::span<const std::byte> peer_ephemeral_public_key,
				  Serializer &s) override;
};

} // namespace SSH
