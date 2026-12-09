// SPDX-License-Identifier: BSD-2-Clause
// Copyright CM4all GmbH
// author: Max Kellermann <max.kellermann@ionos.com>

#pragma once

#include "Key.hxx"
#include "Digest.hxx"
#include "lib/openssl/UniqueEVP.hxx"

/**
 * Describes an elliptic curve supported by #ECDSAKey.
 *
 * @see RFC 5656 6.2.1
 */
struct ECDSACurve {
	/**
	 * The SSH key type and signature algorithm,
	 * e.g. "ecdsa-sha2-nistp256".
	 */
	std::string_view type;

	/**
	 * The SSH curve identifier, e.g. "nistp256".
	 */
	std::string_view identifier;

	/**
	 * The OpenSSL group name, e.g. "P-256".
	 */
	std::string_view group_name;

	int nid;

	DigestAlgorithm digest;
};

extern const ECDSACurve ecdsa_nistp256;

#ifdef HAVE_LIBMD
extern const ECDSACurve ecdsa_nistp384;
#endif

/**
 * Look up a curve by its SSH key type.
 *
 * @return the curve or nullptr if unsupported
 */
[[gnu::pure]]
const ECDSACurve *
FindECDSACurve(std::string_view type) noexcept;

/**
 * A #SecretKey implementation for ECDSA keys.
 *
 * @see RFC 5656 6.2
 */
class ECDSAKey final : public SecretKey {
	const ECDSACurve &curve;

	UniqueEVP_PKEY key;

public:
	struct Generate {};
	ECDSAKey(Generate, const ECDSACurve &_curve);

	/**
	 * @param _key a key on the given curve
	 */
	ECDSAKey(const ECDSACurve &_curve, UniqueEVP_PKEY &&_key) noexcept
		:curve(_curve), key(std::move(_key)) {}

	std::string_view GetType() const noexcept override;
	std::string_view GetAlgorithms() const noexcept override;
	void SerializePublic(SSH::Serializer &s) const override;
	bool Verify(std::span<const std::byte> message,
		    std::span<const std::byte> signature) const override;
	void Sign(SSH::Serializer &s, std::span<const std::byte> src,
		  std::string_view algorithm) const override;
	void SerializeSecret(SSH::Serializer &s) const override;
};
