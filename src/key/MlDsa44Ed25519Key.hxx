// SPDX-License-Identifier: BSD-2-Clause
// Copyright CM4all GmbH
// author: Max Kellermann <max.kellermann@ionos.com>

#pragma once

#include "Key.hxx"
#include "openssl/MlDsa.hxx"
#include "lib/openssl/UniqueEVP.hxx"
#include "lib/sodium/SignEd25519Types.hxx"

#include <array>

/**
 * A #SecretKey implementation for "ssh-mldsa44-ed25519" keys
 * (ML-DSA-44 and Ed25519 composite signatures).
 *
 * @see https://datatracker.ietf.org/doc/draft-miller-sshm-mldsa44-ed25519-composite-sigs/
 * @see https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-sigs/
 */
class MlDsa44Ed25519Key final : public SecretKey {
public:
	static constexpr std::size_t MLDSA_PUBLIC_KEY_SIZE = 1312;

	/**
	 * The ML-DSA-44 public key followed by the Ed25519 public
	 * key.
	 */
	static constexpr std::size_t PUBLIC_KEY_SIZE = MLDSA_PUBLIC_KEY_SIZE + sizeof(Ed25519PublicKey);

	/**
	 * The ML-DSA-44 seed followed by the Ed25519 seed.
	 */
	static constexpr std::size_t SECRET_KEY_SIZE = MLDSA_SEED_SIZE + sizeof(Ed25519Seed);

private:
	std::array<std::byte, PUBLIC_KEY_SIZE> public_key;
	Ed25519SecretKey ed25519_secret_key;

	UniqueEVP_PKEY mldsa_key;

public:
	struct Generate{};
	explicit MlDsa44Ed25519Key(Generate);

	explicit MlDsa44Ed25519Key(std::span<const std::byte, SECRET_KEY_SIZE> secret_key);

	/**
	 * Construct a public key (without secret key).
	 */
	explicit MlDsa44Ed25519Key(std::span<const std::byte, PUBLIC_KEY_SIZE> _public_key);

	~MlDsa44Ed25519Key() noexcept override;

	std::string_view GetType() const noexcept override;
	std::string_view GetAlgorithms() const noexcept override;
	void SerializePublic(SSH::Serializer &s) const override;
	bool Verify(std::span<const std::byte> message,
		    std::span<const std::byte> signature) const override;
	void Sign(SSH::Serializer &s, std::span<const std::byte> src,
		  std::string_view algorithm) const override;
	void SerializeSecret(SSH::Serializer &s) const override;
};
