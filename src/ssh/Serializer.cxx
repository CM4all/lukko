// SPDX-License-Identifier: BSD-2-Clause
// Copyright CM4all GmbH
// author: Max Kellermann <max.kellermann@ionos.com>

#include "Serializer.hxx"
#include "memory/fb_pool.hxx"
#include "memory/SlicePool.hxx"

namespace SSH {

Serializer::Serializer() noexcept
	:buffer(static_cast<std::byte *>(nullptr), BUFFER_SIZE)
{
	auto alloc = fb_pool_get().Alloc();
	area = alloc.area;
	buffer = std::span<std::byte, BUFFER_SIZE>{static_cast<std::byte *>(alloc.Steal()), BUFFER_SIZE};
}

Serializer::~Serializer() noexcept
{
	if (buffer.data() != nullptr)
		fb_pool_get().Free(*area, buffer.data());
}

} // namespace SSH
