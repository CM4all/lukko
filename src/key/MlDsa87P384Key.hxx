// SPDX-License-Identifier: BSD-2-Clause
// Copyright CM4all GmbH
// author: Max Kellermann <max.kellermann@ionos.com>

#pragma once

#include "Key.hxx"
#include "openssl/MlDsa.hxx"
#include "lib/openssl/UniqueEVP.hxx"

#include <array>

/**
 * A #SecretKey implementation for "ssh-mldsa87-p384" keys (ML-DSA-87
 * and ECDSA P-384 composite signatures).
 *
 * @see https://datatracker.ietf.org/doc/draft-ietf-sshm-composite-sigs/
 * @see https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-sigs/
 */
class MlDsa87P384Key final : public SecretKey {
public:
	static constexpr std::size_t MLDSA_PUBLIC_KEY_SIZE = 2592;

private:
	std::array<std::byte, MLDSA_PUBLIC_KEY_SIZE> mldsa_public_key;

	UniqueEVP_PKEY mldsa_key, ecdsa_key;

public:
	struct Generate{};
	explicit MlDsa87P384Key(Generate);

	/**
	 * @param _ecdsa_key a P-384 key pair
	 */
	MlDsa87P384Key(std::span<const std::byte, MLDSA_SEED_SIZE> mldsa_seed,
		       UniqueEVP_PKEY &&_ecdsa_key);

	/**
	 * Construct a public key (without secret key).
	 *
	 * @param _ecdsa_key a P-384 public key
	 */
	MlDsa87P384Key(std::span<const std::byte, MLDSA_PUBLIC_KEY_SIZE> _mldsa_public_key,
		       UniqueEVP_PKEY &&_ecdsa_key);

	std::string_view GetType() const noexcept override;
	std::string_view GetAlgorithms() const noexcept override;
	void SerializePublic(SSH::Serializer &s) const override;
	bool Verify(std::span<const std::byte> message,
		    std::span<const std::byte> signature) const override;
	void Sign(SSH::Serializer &s, std::span<const std::byte> src,
		  std::string_view algorithm) const override;
	void SerializeSecret(SSH::Serializer &s) const override;
};
