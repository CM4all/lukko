// SPDX-License-Identifier: BSD-2-Clause
// Copyright CM4all GmbH
// author: Max Kellermann <max.kellermann@ionos.com>

#include "Parser.hxx"
#include "Ed25519Key.hxx"
#include "ssh/Deserializer.hxx"
#include "lib/sodium/Base64Alloc.hxx"
#include "util/AllocatedArray.hxx"
#include "util/SpanCast.hxx"
#include "util/StringCompare.hxx"
#include "util/StringStrip.hxx"
#include "config.h"

#ifdef HAVE_LIBDECAF
#include "Ed448Key.hxx"
#endif

#ifdef HAVE_OPENSSL
#include "key/RSAKey.hxx"
#include "key/ECDSAKey.hxx"
#include "key/MlDsa44Ed25519Key.hxx"
#include "openssl/DeserializeEC.hxx"
#include "openssl/DeserializeRSA.hxx"
#include "lib/openssl/Error.hxx"

#ifdef HAVE_LIBMD
#include "key/MlDsa87P384Key.hxx"
#endif
#endif

using std::string_view_literals::operator""sv;

#if defined(HAVE_OPENSSL) && defined(HAVE_LIBMD)

struct MlDsa87P384PublicKey {
	std::span<const std::byte, MlDsa87P384Key::MLDSA_PUBLIC_KEY_SIZE> mldsa;

	/**
	 * The encoded ECDSA P-384 point.
	 */
	std::span<const std::byte> q;
};

static MlDsa87P384PublicKey
ParseMlDsa87P384PublicKey(std::span<const std::byte> src)
{
	if (src.size() < MlDsa87P384Key::MLDSA_PUBLIC_KEY_SIZE)
		throw std::invalid_argument{"Malformed mldsa87-p384 key"};

	SSH::Deserializer d{src.subspan(MlDsa87P384Key::MLDSA_PUBLIC_KEY_SIZE)};
	const auto q = d.ReadLengthEncoded();
	d.ExpectEnd();

	return {src.first<MlDsa87P384Key::MLDSA_PUBLIC_KEY_SIZE>(), q};
}

#endif

static constexpr auto openssh_key_v1_magic = "openssh-key-v1\0"sv;
static constexpr auto begin_openssh_private_key = "-----BEGIN OPENSSH PRIVATE KEY-----"sv;
static constexpr auto end_openssh_private_key = "-----END OPENSSH PRIVATE KEY-----"sv;

[[gnu::pure]]
static bool
StartsWith(std::span<const std::byte> &s, std::string_view prefix) noexcept
{
	return s.size() >= prefix.size() &&
		ToStringView(s.first(prefix.size())) == prefix;
}

static bool
SkipPrefix(std::span<const std::byte> &s, std::string_view prefix) noexcept
{
	const bool match = StartsWith(s, prefix);
	if (match)
		s = s.subspan(prefix.size());
	return match;
}

/**
 * Parse a SSH-Agent key.
 *
 * @see https://datatracker.ietf.org/doc/html/draft-miller-ssh-agent-04
 */
static std::unique_ptr<SecretKey>
ParseSSHAgentKey(SSH::Deserializer &d)
{
	const auto key_type = d.ReadString();

	if (key_type == "ssh-ed25519"sv) {
		const auto public_key = d.ReadLengthEncoded();
		const auto secret_key = d.ReadLengthEncoded();
		if (public_key.size() != 32 || secret_key.size() != 64)
			throw std::invalid_argument{"Malformed ed25519 key"};

		return std::make_unique<Ed25519Key>(public_key.first<32>(),
						    secret_key.first<64>());
#ifdef HAVE_LIBDECAF
	} else if (key_type == "ssh-ed448"sv) {
		// the public key is derived from the secret key
		d.ReadLengthEncoded();

		/* like ssh-ed25519, the secret key is followed by the
		   public key */
		const auto secret_key = d.ReadLengthEncoded();
		if (secret_key.size() != Ed448Key::SECRET_KEY_SIZE + Ed448Key::PUBLIC_KEY_SIZE)
			throw std::invalid_argument{"Malformed ed448 key"};

		return std::make_unique<Ed448Key>(Ed448Key::Secret{},
						  secret_key.first<Ed448Key::SECRET_KEY_SIZE>());
#endif // HAVE_LIBDECAF
#ifdef HAVE_OPENSSL
	} else if (key_type == "ssh-rsa"sv) {
		const auto n = d.ReadLengthEncoded();
		const auto e = d.ReadLengthEncoded();
		const auto d_ = d.ReadLengthEncoded();
		const auto iqmp = d.ReadLengthEncoded();
		const auto p = d.ReadLengthEncoded();
		const auto q = d.ReadLengthEncoded();

		return std::make_unique<RSAKey>(DeserializeRSA(n, e, d_, iqmp, p, q));
	} else if (const auto *curve = FindECDSACurve(key_type)) {
		if (d.ReadString() != curve->identifier)
			throw std::invalid_argument{"Wrong ECDSA curve"};

		const auto q = d.ReadLengthEncoded();
		const auto d_ = d.ReadLengthEncoded();

		return std::make_unique<ECDSAKey>(*curve, DeserializeEC(curve->group_name, q, d_));
	} else if (key_type == "ssh-mldsa44-ed25519"sv) {
		// the public key is derived from the secret key
		d.ReadLengthEncoded();

		const auto secret_key = d.ReadLengthEncoded();
		if (secret_key.size() != MlDsa44Ed25519Key::SECRET_KEY_SIZE)
			throw std::invalid_argument{"Malformed mldsa44-ed25519 key"};

		return std::make_unique<MlDsa44Ed25519Key>(secret_key.first<MlDsa44Ed25519Key::SECRET_KEY_SIZE>());
#ifdef HAVE_LIBMD
	} else if (key_type == "ssh-mldsa87-p384"sv) {
		// the ML-DSA public key is derived from the seed
		const auto q = ParseMlDsa87P384PublicKey(d.ReadLengthEncoded()).q;

		const auto secret_key = d.ReadLengthEncoded();
		if (secret_key.size() < MLDSA_SEED_SIZE)
			throw std::invalid_argument{"Malformed mldsa87-p384 key"};

		SSH::Deserializer sd{secret_key.subspan(MLDSA_SEED_SIZE)};
		const auto d_ = sd.ReadLengthEncoded();
		sd.ExpectEnd();

		return std::make_unique<MlDsa87P384Key>(secret_key.first<MLDSA_SEED_SIZE>(),
							DeserializeEC(ecdsa_nistp384.group_name, q, d_));
#endif // HAVE_LIBMD
#endif // HAVE_OPENSSL
	} else
		throw std::invalid_argument{"Unsupported key type"};
}

static std::unique_ptr<SecretKey>
ParseOpenSSHV1PrivateKeys(std::span<const std::byte> src)
{
	SSH::Deserializer d{src};

	const auto check1 = d.ReadU32();
	const auto check2 = d.ReadU32();
	if (check1 != check2)
		throw std::invalid_argument{"Malformed private key"};

	return ParseSSHAgentKey(d);
}

static std::unique_ptr<SecretKey>
ParseOpenSSHV1(std::span<const std::byte> src)
{
	SSH::Deserializer d{src};

	if (const auto ciphername = d.ReadString(); ciphername != "none"sv)
		throw std::invalid_argument{"Encrypted keys not supported"};

	if (const auto kdfname = d.ReadString(); kdfname != "none"sv)
		throw std::invalid_argument{"Encrypted keys not supported"};

	if (const auto kdfoptions = d.ReadString(); !kdfoptions.empty())
		throw std::invalid_argument{"Encrypted keys not supported"};

	const uint_least64_t n_keys = d.ReadU32();

	// skip public keys
	for (uint_least64_t i = 0; i < n_keys; ++i)
		d.ReadLengthEncoded();

	const auto private_keys = d.ReadLengthEncoded();
	return ParseOpenSSHV1PrivateKeys(private_keys);
}

static std::unique_ptr<SecretKey>
ParseOpenSSHBase64PrivateKey(std::string_view src)
{
	src = Strip(src);
	if (!RemoveSuffix(src, end_openssh_private_key))
		throw std::invalid_argument{"OpenSSH base64 trailer not found"};

	auto bin = DecodeBase64IgnoreWhitespace(src);
	if (bin == nullptr)
		throw std::invalid_argument{"base64 decoding failed"};

	return ParseSecretKey(bin);
}

std::unique_ptr<PublicKey>
ParsePublicKeyBlob(std::span<const std::byte> src)
try {
	SSH::Deserializer d{src};
	const auto algorithm = d.ReadString();

	if (algorithm == "ssh-ed25519"sv) {
		const auto public_key = d.ReadLengthEncoded();
		if (public_key.size() != 32)
			throw std::invalid_argument{"Malformed ed25519 key"};

		std::array<std::byte, 64> fake_secret_key{};

		return std::make_unique<Ed25519Key>(public_key.first<32>(),
						    fake_secret_key);
#ifdef HAVE_LIBDECAF
	} else if (algorithm == "ssh-ed448"sv) {
		const auto public_key = d.ReadLengthEncoded();
		if (public_key.size() != Ed448Key::PUBLIC_KEY_SIZE)
			throw std::invalid_argument{"Malformed ed448 key"};

		return std::make_unique<Ed448Key>(public_key.first<Ed448Key::PUBLIC_KEY_SIZE>());
#endif // HAVE_LIBDECAF
#ifdef HAVE_OPENSSL
	} else if (algorithm == "ssh-rsa"sv) {
		const auto e = d.ReadLengthEncoded();
		const auto n = d.ReadLengthEncoded();

		return std::make_unique<RSAKey>(DeserializeRSAPublic(e, n));
	} else if (const auto *curve = FindECDSACurve(algorithm)) {
		if (d.ReadString() != curve->identifier)
			throw std::invalid_argument{"Wrong ECDSA curve"};

		const auto q = d.ReadLengthEncoded();

		return std::make_unique<ECDSAKey>(*curve, DeserializeECPublic(curve->group_name, q));
	} else if (algorithm == "ssh-mldsa44-ed25519"sv) {
		const auto public_key = d.ReadLengthEncoded();
		if (public_key.size() != MlDsa44Ed25519Key::PUBLIC_KEY_SIZE)
			throw std::invalid_argument{"Malformed mldsa44-ed25519 key"};

		return std::make_unique<MlDsa44Ed25519Key>(public_key.first<MlDsa44Ed25519Key::PUBLIC_KEY_SIZE>());
#ifdef HAVE_LIBMD
	} else if (algorithm == "ssh-mldsa87-p384"sv) {
		const auto public_key = ParseMlDsa87P384PublicKey(d.ReadLengthEncoded());
		return std::make_unique<MlDsa87P384Key>(public_key.mldsa,
							DeserializeECPublic(ecdsa_nistp384.group_name,
									    public_key.q));
#endif // HAVE_LIBMD
#endif // HAVE_OPENSSL
	} else
		throw std::invalid_argument{"Unsupported key algorithm"};
} catch (SSH::MalformedPacket) {
	throw std::invalid_argument{"Malformed key file"};
}

std::unique_ptr<SecretKey>
ParseSecretKey(std::span<const std::byte> src)
try {
	if (SkipPrefix(src, openssh_key_v1_magic))
		return ParseOpenSSHV1(src);
	else if (SkipPrefix(src, begin_openssh_private_key))
		return ParseOpenSSHBase64PrivateKey(ToStringView(src));
	else
		throw std::invalid_argument{"Unrecognized key format"};
} catch (SSH::MalformedPacket) {
	throw std::invalid_argument{"Malformed key file"};
}
