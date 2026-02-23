#include <cassert>
#include <iostream>
#include <string>
#include <vector>

#include "schnorr.hpp"

using schnorr::BigInt;
using schnorr::SchnorrIdentification;
using schnorr::SchnorrSignatureScheme;

namespace {

std::vector<uint8_t> to_bytes(const std::string& s) {
    return std::vector<uint8_t>(s.begin(), s.end());
}

void test_signature_positive() {
    SchnorrSignatureScheme scheme(BigInt("1623299"), BigInt("811649"), BigInt("1109409"));
    assert(scheme.valid());

    auto [sk, pk] = scheme.generate_key();
    auto msg = to_bytes("hello world");
    auto sig = scheme.sign(sk, pk, msg);

    assert(scheme.verify(pk, msg, sig));
}

void test_signature_tampered_message_fails() {
    SchnorrSignatureScheme scheme(BigInt("1623299"), BigInt("811649"), BigInt("1109409"));
    auto [sk, pk] = scheme.generate_key();

    auto msg = to_bytes("hello world");
    auto sig = scheme.sign(sk, pk, msg);

    auto tampered = to_bytes("hello world!");
    assert(!scheme.verify(pk, tampered, sig));
}

void test_identification_positive() {
    SchnorrSignatureScheme scheme(BigInt("1623299"), BigInt("811649"), BigInt("1109409"));
    auto [issuer_sk, issuer_pk] = scheme.generate_key();

    SchnorrIdentification protocol(scheme);

    BigInt identity = 123;
    auto [iss_secret, iss_params] = protocol.issue_params(identity);
    auto cert = protocol.issue_certificate(issuer_sk, issuer_pk, iss_params);
    auto [ver_secret, ver_req] = protocol.verification_request(cert);
    auto challenge = protocol.verification_challenge(issuer_pk, ver_req);

    assert(challenge.has_value());

    auto response = protocol.verification_response(*challenge, iss_secret, ver_secret);
    assert(protocol.verification(ver_req, *challenge, response));
}

void test_identification_tampered_certificate_fails() {
    SchnorrSignatureScheme scheme(BigInt("1623299"), BigInt("811649"), BigInt("1109409"));
    auto [issuer_sk, issuer_pk] = scheme.generate_key();

    SchnorrIdentification protocol(scheme);

    BigInt identity = 123;
    auto [iss_secret, iss_params] = protocol.issue_params(identity);
    auto cert = protocol.issue_certificate(issuer_sk, issuer_pk, iss_params);
    cert.signature.s += 1;

    auto [ver_secret, ver_req] = protocol.verification_request(cert);
    (void)ver_secret;
    auto challenge = protocol.verification_challenge(issuer_pk, ver_req);

    assert(!challenge.has_value());
    (void)iss_secret;
}

void test_identification_tampered_challenge_fails() {
    SchnorrSignatureScheme scheme(BigInt("1623299"), BigInt("811649"), BigInt("1109409"));
    auto [issuer_sk, issuer_pk] = scheme.generate_key();

    SchnorrIdentification protocol(scheme);

    BigInt identity = 123;
    auto [iss_secret, iss_params] = protocol.issue_params(identity);
    auto cert = protocol.issue_certificate(issuer_sk, issuer_pk, iss_params);
    auto [ver_secret, ver_req] = protocol.verification_request(cert);
    auto challenge = protocol.verification_challenge(issuer_pk, ver_req);

    assert(challenge.has_value());

    auto response = protocol.verification_response(*challenge, iss_secret, ver_secret);

    auto tampered_challenge = *challenge;
    tampered_challenge.r += 1;

    assert(!protocol.verification(ver_req, tampered_challenge, response));
}

void test_identification_tampered_response_fails() {
    SchnorrSignatureScheme scheme(BigInt("1623299"), BigInt("811649"), BigInt("1109409"));
    auto [issuer_sk, issuer_pk] = scheme.generate_key();

    SchnorrIdentification protocol(scheme);

    BigInt identity = 123;
    auto [iss_secret, iss_params] = protocol.issue_params(identity);
    auto cert = protocol.issue_certificate(issuer_sk, issuer_pk, iss_params);
    auto [ver_secret, ver_req] = protocol.verification_request(cert);
    auto challenge = protocol.verification_challenge(issuer_pk, ver_req);

    assert(challenge.has_value());

    auto response = protocol.verification_response(*challenge, iss_secret, ver_secret);
    response.p += 1;

    assert(!protocol.verification(ver_req, *challenge, response));
}

} // namespace

int main() {
    test_signature_positive();
    test_signature_tampered_message_fails();
    test_identification_positive();
    test_identification_tampered_certificate_fails();
    test_identification_tampered_challenge_fails();
    test_identification_tampered_response_fails();

    std::cout << "All Schnorr tests passed.\n";
    return 0;
}
