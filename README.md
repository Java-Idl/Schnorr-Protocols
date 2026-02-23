# Schnorr Protocols (C++17)

This repository contains a C++17 implementation of core Schnorr protocols inspired by:

- https://github.com/AlvinHon/schnorr

Implemented components:

- Schnorr Signature Scheme (discrete logarithm / finite field variant)
- Schnorr Identification Protocol (issuer-user-verifier interactive flow)

## Features

- Big integer arithmetic via GMP C++ (`gmpxx`)
- Internal SHA-256 implementation for challenge hashing
- Clean reusable API in [include/schnorr.hpp](include/schnorr.hpp)
- Demo executable in [src/main.cpp](src/main.cpp)
- Regression tests in [tests/schnorr_tests.cpp](tests/schnorr_tests.cpp)

## Project Layout

- [CMakeLists.txt](CMakeLists.txt) — build and test targets
- [include/schnorr.hpp](include/schnorr.hpp) — protocol types and public API
- [src/schnorr.cpp](src/schnorr.cpp) — protocol implementation
- [src/main.cpp](src/main.cpp) — quick end-to-end demo
- [tests/schnorr_tests.cpp](tests/schnorr_tests.cpp) — positive and negative tests

## Prerequisites

- C++17 compiler
- GMP libraries (`gmp`, `gmpxx`)
- Optional: CMake 3.15+

## Build and Run (CMake)

```powershell
cmake -S . -B build
cmake --build build --config Release
```

Run demo:

```powershell
./build/schnorr_demo
```

Run tests:

```powershell
ctest --test-dir build --output-on-failure
```

## Build and Run (g++ fallback)

If CMake is unavailable, you can build directly:

```powershell
g++ -std=c++17 -O2 -Iinclude src/schnorr.cpp src/main.cpp -lgmpxx -lgmp -o schnorr_demo.exe
.\schnorr_demo.exe
```

Run tests directly:

```powershell
g++ -std=c++17 -O2 -Iinclude src/schnorr.cpp tests/schnorr_tests.cpp -lgmpxx -lgmp -o schnorr_tests.exe
.\schnorr_tests.exe
```

## Expected Demo Output

- `Signature verification: PASS`
- `Identification protocol: PASS`

## Protocol Flow

Identification flow implemented in this project:

1. Issue params: pick `e`, compute `v = a^(-e) mod p`
2. Issue certificate: sign hash of `(i || v)`
3. Verification request: pick `k`, compute `y = a^k mod p`
4. Verification challenge: verify certificate signature, then issue random `r`
5. Verification response: compute `p = k + r*e mod q`
6. Verification: check `y == a^p * v^r mod p`

## Security Note

This implementation is intended for educational/reference use. Before production usage, add comprehensive cryptographic hardening (constant-time operations, side-channel reviews, audited primitives, secure randomness policies, and protocol-level threat modeling).
