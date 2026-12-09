// SPDX-License-Identifier: BSD-2-Clause
// Copyright CM4all GmbH
// author: Max Kellermann <max.kellermann@ionos.com>

#include "Ed448Key.hxx"
#include "ssh/Serializer.hxx"
#include "ssh/Deserializer.hxx"
#include "system/Urandom.hxx"

#include <sodium/utils.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <stdexcept>

using std::string_view_literals::operator""sv;

static constexpr std::size_t SIGNATURE_SIZE = DECAF_EDDSA_448_SIGNATURE_BYTES;

static const uint8_t *
ToUint8(std::span<const std::byte> s) noexcept
{
	return reinterpret_cast<const uint8_t *>(s.data());
}

Ed448Key::Ed448Key(Generate)
{
	std::array<std::byte, SECRET_KEY_SIZE> secret_key;
	UrandomFill(secret_key);
	decaf_ed448_derive_keypair(keypair, ToUint8(secret_key));
	sodium_memzero(secret_key.data(), secret_key.size());
}

Ed448Key::Ed448Key(Secret, std::span<const std::byte, SECRET_KEY_SIZE> secret_key) noexcept
{
	decaf_ed448_derive_keypair(keypair, ToUint8(secret_key));
}

Ed448Key::Ed448Key(std::span<const std::byte, PUBLIC_KEY_SIZE> public_key) noexcept
{
	std::ranges::fill(keypair->privkey, 0);
	std::ranges::copy(public_key, reinterpret_cast<std::byte *>(keypair->pubkey));
}

Ed448Key::~Ed448Key() noexcept
{
	decaf_ed448_keypair_destroy(keypair);
}

std::string_view
Ed448Key::GetType() const noexcept
{
	return "ssh-ed448"sv;
}

std::string_view
Ed448Key::GetAlgorithms() const noexcept
{
	return "ssh-ed448"sv;
}

void
Ed448Key::SerializePublic(SSH::Serializer &s) const
{
	s.WriteString(GetType());

	const auto key_length = s.PrepareLength();
	s.WriteN(std::as_bytes(std::span{keypair->pubkey}));
	s.CommitLength(key_length);
}

bool
Ed448Key::Verify(std::span<const std::byte> message,
		 std::span<const std::byte> signature) const
{
	SSH::Deserializer d{signature};
	const auto algorithm = d.ReadString();
	if (algorithm != GetAlgorithms())
		throw std::invalid_argument{"Wrong algorithm"};

	signature = d.ReadLengthEncoded();
	if (signature.size() != SIGNATURE_SIZE)
		throw std::invalid_argument{"Malformed Ed448 signature"};

	return decaf_ed448_verify(ToUint8(signature), keypair->pubkey,
				  ToUint8(message), message.size(),
				  0, nullptr, 0) == DECAF_SUCCESS;
}

void
Ed448Key::Sign(SSH::Serializer &s, std::span<const std::byte> src,
	       std::string_view algorithm) const
{
	assert(algorithm == GetAlgorithms());

	s.WriteString(algorithm);

	s.WriteU32(SIGNATURE_SIZE);
	auto signature = s.WriteN<SIGNATURE_SIZE>();
	decaf_ed448_keypair_sign(reinterpret_cast<uint8_t *>(signature.data()),
				 keypair, ToUint8(src), src.size(),
				 0, nullptr, 0);
}

void
Ed448Key::SerializeSecret(SSH::Serializer &s) const
{
	SerializePublic(s);

	// like ssh-ed25519, the secret key is followed by the public key
	s.WriteU32(SECRET_KEY_SIZE + PUBLIC_KEY_SIZE);
	s.WriteN(std::as_bytes(std::span{keypair->privkey}));
	s.WriteN(std::as_bytes(std::span{keypair->pubkey}));
}
