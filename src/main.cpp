#include <iostream>
#include <string>
#include <vector>

#include "schnorr.hpp"

int main() {
    using schnorr::BigInt;
    using schnorr::SchnorrIdentification;
    using schnorr::SchnorrSignatureScheme;

    const BigInt p("1623299");
    const BigInt q("811649");
    const BigInt a("1109409");

    SchnorrSignatureScheme scheme(p, q, a);
    if (!scheme.valid()) {
        std::cerr << "Invalid Schnorr group parameters.\n";
        return 1;
    }

    auto [issuer_sk, issuer_pk] = scheme.generate_key();

    const std::string msg = "hello world";
    const std::vector<uint8_t> message(msg.begin(), msg.end());
    auto signature = scheme.sign(issuer_sk, issuer_pk, message);
    const bool signature_ok = scheme.verify(issuer_pk, message, signature);

    SchnorrIdentification protocol(scheme);

    BigInt identity = 123;
    auto [iss_secret, iss_params] = protocol.issue_params(identity);
    auto cert = protocol.issue_certificate(issuer_sk, issuer_pk, iss_params);
    auto [ver_secret, ver_req] = protocol.verification_request(cert);
    auto challenge_opt = protocol.verification_challenge(issuer_pk, ver_req);

    if (!challenge_opt.has_value()) {
        std::cerr << "Certificate verification failed during challenge stage.\n";
        return 1;
    }

    auto ver_res = protocol.verification_response(*challenge_opt, iss_secret, ver_secret);
    const bool identification_ok = protocol.verification(ver_req, *challenge_opt, ver_res);

    std::cout << "Signature verification: " << (signature_ok ? "PASS" : "FAIL") << "\n";
    std::cout << "Identification protocol: " << (identification_ok ? "PASS" : "FAIL") << "\n";

    return (signature_ok && identification_ok) ? 0 : 2;
}
