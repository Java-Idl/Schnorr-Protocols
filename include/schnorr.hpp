#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <random>
#include <string>
#include <vector>

#include <gmpxx.h>

namespace schnorr {

using BigInt = mpz_class;

struct Signature {
    BigInt s;
    BigInt e;
};

struct SigningKey {
    BigInt d;
};

struct PublicKey {
    BigInt p;
};

class SchnorrSignatureScheme {
public:
    SchnorrSignatureScheme(BigInt prime_p, BigInt order_q, BigInt generator_a);

    bool valid() const;

    std::pair<SigningKey, PublicKey> generate_key();
    Signature sign(const SigningKey& key, const PublicKey& pub_key, const std::vector<uint8_t>& message);
    bool verify(const PublicKey& pub_key, const std::vector<uint8_t>& message, const Signature& signature) const;

    const BigInt& p() const { return p_; }
    const BigInt& q() const { return q_; }
    const BigInt& a() const { return a_; }

    static std::vector<uint8_t> encode_bigint(const BigInt& x);
    static std::vector<uint8_t> concat_with_lengths(const std::vector<std::vector<uint8_t>>& parts);

private:
    BigInt p_;
    BigInt q_;
    BigInt a_;

    mutable std::mt19937_64 rng_;

    BigInt random_scalar();
    BigInt neg(const BigInt& x) const;
    BigInt mod_pow(BigInt base, BigInt exp, const BigInt& mod) const;
    BigInt scalar_from_hash(const std::vector<uint8_t>& input) const;
};

struct IssueSecret {
    BigInt e;
};

struct IssueParams {
    BigInt i;
    BigInt v;
};

struct IssueCertificate {
    IssueParams params;
    Signature signature;
};

struct VerificationRequestSecret {
    BigInt k;
};

struct VerificationRequest {
    IssueCertificate certificate;
    BigInt y;
};

struct VerificationChallenge {
    BigInt r;
};

struct VerificationResponse {
    BigInt p;
};

class SchnorrIdentification {
public:
    explicit SchnorrIdentification(const SchnorrSignatureScheme& scheme);

    BigInt random_identity();
    std::pair<IssueSecret, IssueParams> issue_params(const BigInt& identity);
    IssueCertificate issue_certificate(const SigningKey& issuer_signing_key, const PublicKey& issuer_public_key, const IssueParams& params);
    std::pair<VerificationRequestSecret, VerificationRequest> verification_request(const IssueCertificate& cert);
    std::optional<VerificationChallenge> verification_challenge(const PublicKey& issuer_public_key, const VerificationRequest& request);
    VerificationResponse verification_response(const VerificationChallenge& challenge, const IssueSecret& issue_secret, const VerificationRequestSecret& request_secret);
    bool verification(const VerificationRequest& request, const VerificationChallenge& challenge, const VerificationResponse& response) const;

private:
    SchnorrSignatureScheme scheme_;
    mutable std::mt19937_64 rng_;

    static BigInt mod_norm(const BigInt& x, const BigInt& mod);
    static BigInt mod_pow(BigInt base, BigInt exp, const BigInt& mod);
    BigInt random_scalar(const BigInt& q);
};

} // namespace schnorr
