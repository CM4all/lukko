// SPDX-License-Identifier: BSD-2-Clause
// Copyright CM4all GmbH
// author: Max Kellermann <max.kellermann@ionos.com>

#include "Ed25519Key.hxx"
#include "ssh/Serializer.hxx"
#include "ssh/Deserializer.hxx"
#include "lib/sodium/SignEd25519.hxx"
#include "system/Urandom.hxx"

#include <sodium/utils.h>

#include <stdexcept>

using std::string_view_literals::operator""sv;

Ed25519Key::Ed25519Key(Generate) noexcept
{
	crypto_sign_ed25519_keypair(public_key, secret_key);
}

Ed25519Key::Ed25519Key(Ed25519PublicKeyView _public_key,
		       Ed25519SecretKeyView _secret_key) noexcept
{
	std::copy(_public_key.begin(), _public_key.end(), public_key.begin());
	std::copy(_secret_key.begin(), _secret_key.end(), secret_key.begin());
}

Ed25519Key::~Ed25519Key() noexcept
{
	sodium_memzero(&secret_key, sizeof(secret_key));
}

std::string_view
Ed25519Key::GetType() const noexcept
{
	return "ssh-ed25519"sv;
}

std::string_view
Ed25519Key::GetAlgorithms() const noexcept
{
	return "ssh-ed25519"sv;
}

void
Ed25519Key::SerializePublic(SSH::Serializer &s) const
{
	s.WriteString(GetType());

	const auto key_length = s.PrepareLength();
	s.WriteN(public_key);
	s.CommitLength(key_length);
}

bool
Ed25519Key::Verify(std::span<const std::byte> message,
		   std::span<const std::byte> signature) const
{
	SSH::Deserializer d{signature};
	const auto algorithm = d.ReadString();
	if (algorithm != GetAlgorithms())
		throw std::invalid_argument{"Wrong algorithm"};

	signature = d.ReadLengthEncoded();
	if (signature.size() != sizeof(Ed25519Signature))
		throw std::invalid_argument{"Malformed Ed25519 signature"};

	return crypto_sign_ed25519_verify_detached(signature.first<sizeof(Ed25519Signature)>(),
						   message, public_key) == 0;
}

void
Ed25519Key::Sign(SSH::Serializer &s, std::span<const std::byte> src,
		 std::string_view algorithm) const
{
	assert(algorithm == GetAlgorithms());

	s.WriteString(algorithm);

	s.WriteU32(sizeof(Ed25519Signature));
	crypto_sign_ed25519_detached(s.WriteN<sizeof(Ed25519Signature)>(),
				     src, secret_key);
}

void
Ed25519Key::SerializeSecret(SSH::Serializer &s) const
{
	SerializePublic(s);
	s.WriteLengthEncoded(secret_key);
}
