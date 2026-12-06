// SPDX-License-Identifier: BSD-2-Clause
// Copyright CM4all GmbH
// author: Max Kellermann <max.kellermann@ionos.com>

#pragma once

#include "lib/sodium/SHA512.hxx"

#include <array>
#include <cstddef>
#include <span>
#include <string_view>

/*
 * Helpers for composite signatures.
 *
 * @see https://datatracker.ietf.org/doc/draft-ietf-sshm-composite-sigs/
 * @see https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-sigs/
 */

static constexpr std::string_view composite_prefix = "CompositeAlgorithmSignatures2025";

/**
 * The message representative M' which is signed by both component
 * algorithms.
 */
template<std::size_t label_size>
using CompositeMPrime = std::array<std::byte, composite_prefix.size() + label_size + 1 + sizeof(SHA512DigestBuffer)>;

void
MakeCompositeMPrime(std::span<std::byte> dest, std::string_view label,
		    std::span<const std::byte> message) noexcept;

/**
 * @param label the composite signature label (a string literal)
 */
template<std::size_t N>
[[gnu::pure]]
CompositeMPrime<N - 1>
MakeCompositeMPrime(const char (&label)[N],
		    std::span<const std::byte> message) noexcept
{
	CompositeMPrime<N - 1> m_prime;
	MakeCompositeMPrime(m_prime, {label, N - 1}, message);
	return m_prime;
}
