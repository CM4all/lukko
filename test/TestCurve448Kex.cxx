// SPDX-License-Identifier: BSD-2-Clause
// Copyright CM4all GmbH
// author: Max Kellermann <max.kellermann@ionos.com>

#include "ssh/KexCurve448.hxx"
#include "ssh/Serializer.hxx"
#include "util/AllocatedArray.hxx"
#include "memory/fb_pool.hxx"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <stdexcept>

static AllocatedArray<std::byte>
GetPublicKey(const SSH::Kex &kex)
{
	SSH::Serializer s;
	kex.SerializeEphemeralPublicKey(s);
	return AllocatedArray{s.Finish()};
}

static AllocatedArray<std::byte>
GetSharedSecret(SSH::Kex &kex, std::span<const std::byte> peer_public_key)
{
	SSH::Serializer s;
	kex.GenerateSharedSecret(peer_public_key, s);
	return AllocatedArray{s.Finish()};
}

TEST(Curve448Kex, Basic)
{
	const ScopeFbPoolInit fb_pool_init;
	SSH::Curve448Kex a, b;
	EXPECT_EQ(a.GetHashAlgorithm(), DigestAlgorithm::SHA512);

	const auto a_public = GetPublicKey(a), b_public = GetPublicKey(b);
	EXPECT_EQ(a_public.size(), 56U);
	EXPECT_EQ(b_public.size(), 56U);

	const auto a_shared = GetSharedSecret(a, b_public);
	const auto b_shared = GetSharedSecret(b, a_public);
	EXPECT_TRUE(std::ranges::equal(std::span<const std::byte>{a_shared},
				       std::span<const std::byte>{b_shared}));

	/* length-prefixed mpint, at most 56 bytes plus a leading
	   zero */
	EXPECT_GT(a_shared.size(), 4U);
	EXPECT_LE(a_shared.size(), 4U + 57U);
}

TEST(Curve448Kex, Invalid)
{
	const ScopeFbPoolInit fb_pool_init;
	SSH::Curve448Kex kex;

	/* wrong size */
	const std::array<std::byte, 32> short_key{std::byte{9}};
	EXPECT_THROW(GetSharedSecret(kex, short_key), std::invalid_argument);

	/* small-order point; the shared secret would be all zero
	   (RFC 8731 section 3.1) */
	const std::array<std::byte, 56> zero_key{};
	EXPECT_THROW(GetSharedSecret(kex, zero_key), std::invalid_argument);
}
