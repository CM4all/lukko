// SPDX-License-Identifier: BSD-2-Clause
// Copyright CM4all GmbH
// author: Max Kellermann <max.kellermann@ionos.com>

#include "KexCurve448.hxx"
#include "Serializer.hxx"
#include "system/Urandom.hxx"
#include "util/ScopeExit.hxx"

#include <sodium/utils.h>

#include <stdexcept>

namespace SSH {

static constexpr std::size_t PUBLIC_KEY_SIZE = DECAF_X448_PUBLIC_BYTES;

static uint8_t *
ToWritableUint8(std::span<std::byte> s) noexcept
{
	return reinterpret_cast<uint8_t *>(s.data());
}

static const uint8_t *
ToUint8(std::span<const std::byte> s) noexcept
{
	return reinterpret_cast<const uint8_t *>(s.data());
}

Curve448Kex::Curve448Kex()
{
	UrandomFill(secret_key);
}

Curve448Kex::~Curve448Kex() noexcept
{
	sodium_memzero(secret_key.data(), secret_key.size());
}

void
Curve448Kex::SerializeEphemeralPublicKey(Serializer &s) const
{
	decaf_x448_derive_public_key(ToWritableUint8(s.WriteN<PUBLIC_KEY_SIZE>()),
				     ToUint8(secret_key));
}

void
Curve448Kex::GenerateSharedSecret(std::span<const std::byte> peer_ephemeral_public_key,
				  Serializer &shared_secret)
{
	if (peer_ephemeral_public_key.size() != PUBLIC_KEY_SIZE)
		throw std::invalid_argument{"Wrong size"};

	std::array<std::byte, PUBLIC_KEY_SIZE> shared_key;
	AtScopeExit(&shared_key) { sodium_memzero(shared_key.data(), shared_key.size()); };

	/* this fails if the shared secret is all zero */
	if (decaf_x448(ToWritableUint8(shared_key), ToUint8(peer_ephemeral_public_key),
		       ToUint8(secret_key)) != DECAF_SUCCESS)
		throw std::invalid_argument{"Invalid EC value"};

	const auto length = shared_secret.PrepareLength();
	shared_secret.WriteBignum2(shared_key);
	shared_secret.CommitLength(length);
}

} // namespace SSH
