// SPDX-License-Identifier: BSD-2-Clause
// Copyright CM4all GmbH
// author: Max Kellermann <max.kellermann@ionos.com>

#pragma once

#include "Key.hxx"
#include "lib/sodium/SignEd25519Types.hxx"

/**
 * A #SecretKey implementation for Ed25519 keys.
 *
 * @see RFC 8709
 */
class Ed25519Key final : public SecretKey {
	Ed25519PublicKey public_key;
	Ed25519SecretKey secret_key;

public:
	struct Generate{};
	explicit Ed25519Key(Generate) noexcept;

	Ed25519Key(Ed25519PublicKeyView _public_key,
		   Ed25519SecretKeyView _secret_key) noexcept;

	~Ed25519Key() noexcept override;

	std::string_view GetType() const noexcept override;
	std::string_view GetAlgorithms() const noexcept override;
	void SerializePublic(SSH::Serializer &s) const override;
	bool Verify(std::span<const std::byte> message,
		    std::span<const std::byte> signature) const override;
	void Sign(SSH::Serializer &s, std::span<const std::byte> src,
		  std::string_view algorithm) const override;
	void SerializeSecret(SSH::Serializer &s) const override;
};
