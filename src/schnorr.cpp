#include "schnorr.hpp"

#include <algorithm>
#include <cstddef>
#include <stdexcept>

namespace schnorr {

namespace {

inline uint32_t rotr(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32 - n));
}

std::array<uint8_t, 32> sha256(const std::vector<uint8_t>& data) {
    static constexpr uint32_t k[64] = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
        0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
        0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
        0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
        0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
        0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
        0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
        0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    };

    uint32_t h[8] = {
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    };

    std::vector<uint8_t> msg = data;
    const uint64_t bit_len = static_cast<uint64_t>(msg.size()) * 8;
    msg.push_back(0x80);
    while ((msg.size() % 64) != 56) {
        msg.push_back(0x00);
    }
    for (int i = 7; i >= 0; --i) {
        msg.push_back(static_cast<uint8_t>((bit_len >> (i * 8)) & 0xff));
    }

    for (size_t chunk = 0; chunk < msg.size(); chunk += 64) {
        uint32_t w[64]{};
        for (size_t i = 0; i < 16; ++i) {
            size_t j = chunk + i * 4;
            w[i] = (static_cast<uint32_t>(msg[j]) << 24) |
                   (static_cast<uint32_t>(msg[j + 1]) << 16) |
                   (static_cast<uint32_t>(msg[j + 2]) << 8) |
                   (static_cast<uint32_t>(msg[j + 3]));
        }
        for (size_t i = 16; i < 64; ++i) {
            const uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }

        uint32_t a = h[0], b = h[1], c = h[2], d = h[3],
                 e = h[4], f = h[5], g = h[6], hh = h[7];

        for (size_t i = 0; i < 64; ++i) {
            const uint32_t s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            const uint32_t ch = (e & f) ^ ((~e) & g);
            const uint32_t temp1 = hh + s1 + ch + k[i] + w[i];
            const uint32_t s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint32_t temp2 = s0 + maj;

            hh = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }

        h[0] += a;
        h[1] += b;
        h[2] += c;
        h[3] += d;
        h[4] += e;
        h[5] += f;
        h[6] += g;
        h[7] += hh;
    }

    std::array<uint8_t, 32> digest{};
    for (size_t i = 0; i < 8; ++i) {
        digest[i * 4] = static_cast<uint8_t>((h[i] >> 24) & 0xff);
        digest[i * 4 + 1] = static_cast<uint8_t>((h[i] >> 16) & 0xff);
        digest[i * 4 + 2] = static_cast<uint8_t>((h[i] >> 8) & 0xff);
        digest[i * 4 + 3] = static_cast<uint8_t>(h[i] & 0xff);
    }
    return digest;
}

BigInt mod_norm(const BigInt& x, const BigInt& mod) {
    BigInt r = x % mod;
    if (r < 0) {
        r += mod;
    }
    return r;
}

} // namespace

SchnorrSignatureScheme::SchnorrSignatureScheme(BigInt prime_p, BigInt order_q, BigInt generator_a)
    : p_(std::move(prime_p)), q_(std::move(order_q)), a_(std::move(generator_a)), rng_(std::random_device{}()) {}

bool SchnorrSignatureScheme::valid() const {
    if (p_ <= 2 || q_ <= 1 || a_ <= 1 || a_ >= p_) {
        return false;
    }
    if (((p_ - 1) % q_) != 0) {
        return false;
    }
    return mod_pow(a_, q_, p_) == 1;
}

std::pair<SigningKey, PublicKey> SchnorrSignatureScheme::generate_key() {
    const BigInt d = random_scalar();
    const BigInt p_pub = mod_pow(a_, neg(d), p_);
    return {SigningKey{d}, PublicKey{p_pub}};
}

Signature SchnorrSignatureScheme::sign(const SigningKey& key, const PublicKey& pub_key, const std::vector<uint8_t>& message) {
    const BigInt k = random_scalar();
    const BigInt r = mod_pow(a_, k, p_);

    const BigInt e = scalar_from_hash(concat_with_lengths({
        encode_bigint(r),
        encode_bigint(pub_key.p),
        message
    }));

    const BigInt s = mod_norm(k + e * key.d, q_);
    return Signature{s, e};
}

bool SchnorrSignatureScheme::verify(const PublicKey& pub_key, const std::vector<uint8_t>& message, const Signature& signature) const {
    const BigInt a_s = mod_pow(a_, mod_norm(signature.s, q_), p_);
    const BigInt p_e = mod_pow(pub_key.p, mod_norm(signature.e, q_), p_);
    const BigInt r_v = mod_norm(a_s * p_e, p_);

    const BigInt e_v = scalar_from_hash(concat_with_lengths({
        encode_bigint(r_v),
        encode_bigint(pub_key.p),
        message
    }));

    return mod_norm(signature.e, q_) == e_v;
}

BigInt SchnorrSignatureScheme::random_scalar() {
    if (q_ <= 2) {
        throw std::runtime_error("invalid q");
    }

    const unsigned bit_count = mpz_sizeinbase(q_.get_mpz_t(), 2);
    const unsigned byte_count = (bit_count + 7u) / 8u;

    while (true) {
        BigInt r = 0;
        std::vector<uint8_t> bytes(byte_count);
        for (unsigned i = 0; i < byte_count; ++i) {
            bytes[i] = static_cast<uint8_t>(rng_() & 0xFF);
        }
        mpz_import(r.get_mpz_t(), bytes.size(), 1, sizeof(uint8_t), 0, 0, bytes.data());
        r %= q_;
        if (r != 0) {
            return r;
        }
    }
}

BigInt SchnorrSignatureScheme::neg(const BigInt& x) const {
    return mod_norm(q_ - mod_norm(x, q_), q_);
}

BigInt SchnorrSignatureScheme::mod_pow(BigInt base, BigInt exp, const BigInt& mod) const {
    if (mod == 1) {
        return 0;
    }
    base = mod_norm(base, mod);
    BigInt result;
    mpz_powm(result.get_mpz_t(), base.get_mpz_t(), exp.get_mpz_t(), mod.get_mpz_t());
    return result;
}

BigInt SchnorrSignatureScheme::scalar_from_hash(const std::vector<uint8_t>& input) const {
    const auto digest = sha256(input);
    BigInt x = 0;
    for (uint8_t b : digest) {
        x <<= 8;
        x += b;
    }
    x %= q_;
    if (x == 0) {
        x = 1;
    }
    return x;
}

std::vector<uint8_t> SchnorrSignatureScheme::encode_bigint(const BigInt& x) {
    if (x == 0) {
        return {0};
    }

    BigInt value = x;
    if (value < 0) {
        value = -value;
    }

    const size_t byte_count = (mpz_sizeinbase(value.get_mpz_t(), 2) + 7u) / 8u;
    std::vector<uint8_t> out(byte_count);
    size_t count_written = 0;
    mpz_export(out.data(), &count_written, 1, sizeof(uint8_t), 0, 0, value.get_mpz_t());
    out.resize(count_written == 0 ? 1 : count_written);
    return out;
}

std::vector<uint8_t> SchnorrSignatureScheme::concat_with_lengths(const std::vector<std::vector<uint8_t>>& parts) {
    std::vector<uint8_t> out;
    for (const auto& part : parts) {
        const uint32_t len = static_cast<uint32_t>(part.size());
        out.push_back(static_cast<uint8_t>((len >> 24) & 0xFF));
        out.push_back(static_cast<uint8_t>((len >> 16) & 0xFF));
        out.push_back(static_cast<uint8_t>((len >> 8) & 0xFF));
        out.push_back(static_cast<uint8_t>(len & 0xFF));
        out.insert(out.end(), part.begin(), part.end());
    }
    return out;
}

SchnorrIdentification::SchnorrIdentification(const SchnorrSignatureScheme& scheme)
    : scheme_(scheme), rng_(std::random_device{}()) {}

BigInt SchnorrIdentification::random_identity() {
    auto [sk, pk] = scheme_.generate_key();
    (void)sk;
    return pk.p;
}

std::pair<IssueSecret, IssueParams> SchnorrIdentification::issue_params(const BigInt& identity) {
    const BigInt e = random_scalar(scheme_.q());
    const BigInt neg_e = mod_norm(scheme_.q() - mod_norm(e, scheme_.q()), scheme_.q());
    const BigInt v = mod_pow(scheme_.a(), neg_e, scheme_.p());
    return {IssueSecret{e}, IssueParams{identity, v}};
}

IssueCertificate SchnorrIdentification::issue_certificate(const SigningKey& issuer_signing_key, const PublicKey& issuer_public_key, const IssueParams& params) {
    const auto message = SchnorrSignatureScheme::concat_with_lengths({
        SchnorrSignatureScheme::encode_bigint(params.i),
        SchnorrSignatureScheme::encode_bigint(params.v)
    });
    Signature sig = scheme_.sign(issuer_signing_key, issuer_public_key, message);
    return IssueCertificate{params, sig};
}

std::pair<VerificationRequestSecret, VerificationRequest> SchnorrIdentification::verification_request(const IssueCertificate& cert) {
    const BigInt k = random_scalar(scheme_.q());
    const BigInt y = mod_pow(scheme_.a(), k, scheme_.p());
    return {VerificationRequestSecret{k}, VerificationRequest{cert, y}};
}

std::optional<VerificationChallenge> SchnorrIdentification::verification_challenge(const PublicKey& issuer_public_key, const VerificationRequest& request) {
    const auto message = SchnorrSignatureScheme::concat_with_lengths({
        SchnorrSignatureScheme::encode_bigint(request.certificate.params.i),
        SchnorrSignatureScheme::encode_bigint(request.certificate.params.v)
    });

    if (!scheme_.verify(issuer_public_key, message, request.certificate.signature)) {
        return std::nullopt;
    }

    const BigInt r = random_scalar(scheme_.q());
    return VerificationChallenge{r};
}

VerificationResponse SchnorrIdentification::verification_response(const VerificationChallenge& challenge, const IssueSecret& issue_secret, const VerificationRequestSecret& request_secret) {
    const BigInt p = (request_secret.k + challenge.r * issue_secret.e) % scheme_.q();
    return VerificationResponse{p < 0 ? p + scheme_.q() : p};
}

bool SchnorrIdentification::verification(const VerificationRequest& request, const VerificationChallenge& challenge, const VerificationResponse& response) const {
    const BigInt a_p = mod_pow(scheme_.a(), response.p, scheme_.p());
    const BigInt v_r = mod_pow(request.certificate.params.v, challenge.r, scheme_.p());
    const BigInt lhs = (a_p * v_r) % scheme_.p();
    const BigInt rhs = request.y % scheme_.p();
    return lhs == rhs;
}

BigInt SchnorrIdentification::mod_norm(const BigInt& x, const BigInt& mod) {
    BigInt r = x % mod;
    if (r < 0) {
        r += mod;
    }
    return r;
}

BigInt SchnorrIdentification::mod_pow(BigInt base, BigInt exp, const BigInt& mod) {
    if (mod == 1) {
        return 0;
    }

    base = mod_norm(base, mod);
    BigInt result;
    mpz_powm(result.get_mpz_t(), base.get_mpz_t(), exp.get_mpz_t(), mod.get_mpz_t());
    return result;
}

BigInt SchnorrIdentification::random_scalar(const BigInt& q) {
    if (q <= 2) {
        throw std::runtime_error("invalid q");
    }

    const unsigned bit_count = mpz_sizeinbase(q.get_mpz_t(), 2);
    const unsigned byte_count = (bit_count + 7u) / 8u;

    while (true) {
        BigInt r = 0;
        std::vector<uint8_t> bytes(byte_count);
        for (unsigned i = 0; i < byte_count; ++i) {
            bytes[i] = static_cast<uint8_t>(rng_() & 0xFF);
        }
        mpz_import(r.get_mpz_t(), bytes.size(), 1, sizeof(uint8_t), 0, 0, bytes.data());
        r %= q;
        if (r != 0) {
            return r;
        }
    }
}

} // namespace schnorr
