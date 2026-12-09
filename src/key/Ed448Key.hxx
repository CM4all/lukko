// SPDX-License-Identifier: BSD-2-Clause
// Copyright CM4all GmbH
// author: Max Kellermann <max.kellermann@ionos.com>

#pragma once

#include "Key.hxx"

#include <decaf/ed448.h>

/**
 * A #SecretKey implementation for Ed448 keys (using libdecaf).
 *
 * @see RFC 8709
 */
class Ed448Key final : public SecretKey {
public:
	static constexpr std::size_t PUBLIC_KEY_SIZE = DECAF_EDDSA_448_PUBLIC_BYTES;
	static constexpr std::size_t SECRET_KEY_SIZE = DECAF_EDDSA_448_PRIVATE_BYTES;

private:
	/**
	 * For public keys, the secret key is all zero.
	 */
	decaf_eddsa_448_keypair_t keypair;

public:
	struct Generate{};
	explicit Ed448Key(Generate);

	/**
	 * Construct from a secret key; the public key is derived from
	 * it.
	 */
	struct Secret{};
	Ed448Key(Secret, std::span<const std::byte, SECRET_KEY_SIZE> secret_key) noexcept;

	/**
	 * Construct a public key (without secret key).
	 */
	explicit Ed448Key(std::span<const std::byte, PUBLIC_KEY_SIZE> public_key) noexcept;

	~Ed448Key() noexcept override;

	std::string_view GetType() const noexcept override;
	std::string_view GetAlgorithms() const noexcept override;
	void SerializePublic(SSH::Serializer &s) const override;
	bool Verify(std::span<const std::byte> message,
		    std::span<const std::byte> signature) const override;
	void Sign(SSH::Serializer &s, std::span<const std::byte> src,
		  std::string_view algorithm) const override;
	void SerializeSecret(SSH::Serializer &s) const override;
};
