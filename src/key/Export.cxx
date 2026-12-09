// SPDX-License-Identifier: BSD-2-Clause
// Copyright CM4all GmbH
// author: Max Kellermann <max.kellermann@ionos.com>

#include "Export.hxx"
#include "Key.hxx"
#include "OpenSSHPrivateKey.hxx"
#include "ssh/Serializer.hxx"
#include "lib/sodium/Base64Alloc.hxx"
#include "util/AllocatedString.hxx"
#include "util/SpanCast.hxx"

#include <sodium/randombytes.h>

using std::string_view_literals::operator""sv;

static constexpr std::size_t BASE64_LINE_LENGTH = 70;

std::string
FormatOpenSSHPrivateKey(const SecretKey &key)
{
	SSH::Serializer s;
	s.WriteN(AsBytes(openssh_key_v1_magic));
	s.WriteString("none"sv); // ciphername
	s.WriteString("none"sv); // kdfname
	s.WriteString({}); // kdfoptions
	s.WriteU32(1); // number of keys

	const auto public_key_length = s.PrepareLength();
	key.SerializePublic(s);
	s.CommitLength(public_key_length);

	const auto private_keys_length = s.PrepareLength();
	const auto private_keys_start = s.Mark();

	const uint_least32_t check = randombytes_random();
	s.WriteU32(check);
	s.WriteU32(check);

	key.SerializeSecret(s);
	s.WriteString({}); // comment

	// pad to the block size of cipher "none"
	for (uint8_t i = 1; (s.Mark() - private_keys_start) % 8 != 0; ++i)
		s.WriteU8(i);

	s.CommitLength(private_keys_length);

	const auto base64 = SodiumBase64(s.Finish());

	std::string result{begin_openssh_private_key};
	result.push_back('\n');

	for (std::string_view rest = base64; !rest.empty();) {
		const auto line = rest.substr(0, BASE64_LINE_LENGTH);
		rest.remove_prefix(line.size());
		result.append(line);
		result.push_back('\n');
	}

	result.append(end_openssh_private_key);
	result.push_back('\n');
	return result;
}

std::string
FormatOpenSSHPublicKey(const PublicKey &key)
{
	SSH::Serializer s;
	key.SerializePublic(s);

	std::string result{key.GetType()};
	result.push_back(' ');
	result.append(SodiumBase64(s.Finish()));
	result.push_back('\n');
	return result;
}
