// SPDX-License-Identifier: BSD-2-Clause
// Copyright CM4all GmbH
// author: Max Kellermann <max.kellermann@ionos.com>

#include "Composite.hxx"
#include "lib/sodium/SHA512.hxx"
#include "util/SpanCast.hxx"

#include <algorithm>
#include <cassert>

void
MakeCompositeMPrime(std::span<std::byte> dest, std::string_view label,
		    std::span<const std::byte> message) noexcept
{
	auto o = std::ranges::copy(AsBytes(composite_prefix), dest.begin()).out;
	o = std::ranges::copy(AsBytes(label), o).out;
	*o++ = std::byte{0}; // empty context
	o = std::ranges::copy(SHA512(message), o).out;
	assert(o == dest.end());
}
