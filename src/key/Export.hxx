// SPDX-License-Identifier: BSD-2-Clause
// Copyright CM4all GmbH
// author: Max Kellermann <max.kellermann@ionos.com>

#pragma once

#include <string>

class PublicKey;
class SecretKey;

/**
 * Format the key as an (unencrypted) OpenSSH private key file.
 *
 * Throws on error.
 *
 * @see https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.key
 */
std::string
FormatOpenSSHPrivateKey(const SecretKey &key);

/**
 * Format the key as one line of an OpenSSH public key file
 * (e.g. "authorized_keys").
 *
 * Throws on error.
 */
std::string
FormatOpenSSHPublicKey(const PublicKey &key);
