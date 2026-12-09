// SPDX-License-Identifier: BSD-2-Clause
// Copyright CM4all GmbH
// author: Max Kellermann <max.kellermann@ionos.com>

#pragma once

#include <string_view>

/*
 * Constants for the OpenSSH private key file format.
 *
 * @see https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.key
 */

// including the null terminator
inline constexpr std::string_view openssh_key_v1_magic{"openssh-key-v1", sizeof("openssh-key-v1")};

inline constexpr std::string_view begin_openssh_private_key = "-----BEGIN OPENSSH PRIVATE KEY-----";
inline constexpr std::string_view end_openssh_private_key = "-----END OPENSSH PRIVATE KEY-----";
