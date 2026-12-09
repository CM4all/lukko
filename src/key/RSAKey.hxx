// SPDX-License-Identifier: BSD-2-Clause
// Copyright CM4all GmbH
// author: Max Kellermann <max.kellermann@ionos.com>

#pragma once

#include "Key.hxx"
#include "lib/openssl/UniqueEVP.hxx"

/**
 * A #SecretKey implementation for RSA keys.
 *
 * @see RFC 4253 6.6
 * @see RFC 8332
 */
class RSAKey final : public SecretKey {
	UniqueEVP_PKEY key;

public:
	struct Generate {};
	explicit RSAKey(Generate);

	explicit RSAKey(UniqueEVP_PKEY &&_key) noexcept
		:key(std::move(_key)) {}

	std::string_view GetType() const noexcept override;
	std::string_view GetAlgorithms() const noexcept override;
	void SerializePublic(SSH::Serializer &s) const override;
	bool Verify(std::span<const std::byte> message,
		    std::span<const std::byte> signature) const override;
	void Sign(SSH::Serializer &s, std::span<const std::byte> src,
		  std::string_view algorithm) const override;
	void SerializeSecret(SSH::Serializer &s) const override;
};
