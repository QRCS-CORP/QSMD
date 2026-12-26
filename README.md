# QSMP: Quantum Secure Messaging Protocol DUPLEX (QSMD)

## Introduction

[![Build](https://github.com/QRCS-CORP/QSMD/actions/workflows/build.yml/badge.svg?branch=main)](https://github.com/QRCS-CORP/QSMD/actions/workflows/build.yml)
[![Windows native](https://github.com/QRCS-CORP/QSMD/actions/workflows/windows-native.yml/badge.svg?branch=main)](https://github.com/QRCS-CORP/QSMD/actions/workflows/windows-native.yml)
[![Native Assurance](https://github.com/QRCS-CORP/QSMD/actions/workflows/native-assurance.yml/badge.svg?branch=main)](https://github.com/QRCS-CORP/QSMD/actions/workflows/native-assurance.yml)
[![CodeQL](https://github.com/QRCS-CORP/QSMD/actions/workflows/codeql-analysis.yml/badge.svg?branch=main)](https://github.com/QRCS-CORP/QSMD/actions/workflows/codeql-analysis.yml)
[![CodeFactor](https://www.codefactor.io/repository/github/qrcs-corp/qsmd/badge)](https://www.codefactor.io/repository/github/qrcs-corp/qsmd)
[![C11](https://img.shields.io/badge/language-C11-315a8d)](CMakeLists.txt)
[![Platform targets](https://img.shields.io/badge/targets-Windows%20%7C%20Linux%20%7C%20macOS-315a8d)](Assurance/README.md)
[![License: QRCS-PREL](https://img.shields.io/badge/license-QRCS--PREL-315a8d)](License.txt)
[![Assurance: Evidence](https://img.shields.io/badge/assurance-evidence%20index-2c6e85)](Assurance/README.md)
[![Doxygen](https://img.shields.io/badge/API-Doxygen-315a8d)](docs/index.html)


> [!IMPORTANT]
> **Protocol Demonstration — QSMP Secure Gateway Available**
>
> This repository contains the **public QSMD protocol library and native regression tests** for research, cryptographic review and proof-of-concept evaluation. The historical Sender/Listener projects are not part of the current public distribution.
>
> The commercial **QSMP Secure Gateway** adds protected IPv4/IPv6 routing on Windows and Linux, managed peer trust, graphical and command-line administration, symmetric and asymmetric ratchet controls, live security telemetry, authenticated audit, diagnostics, and signed update staging.
>
> **[Explore QSMP Secure Gateway and request a 14-day evaluation](https://qrcscorp.ca/technology/qsmp.html).**

**QSMP DUPLEX** is a post-quantum secure messaging protocol providing mutual authentication and encrypted tunnel establishment between two peers. Both parties hold long-term asymmetric signing key pairs, and each verifies the other's identity before any secret material is exchanged. Engineered from the ground up to address the cryptographic challenges posed by quantum computing, QSMD avoids the design compromises and legacy constraints of protocols such as TLS, SSH, and PGP. There is no runtime cipher-suite negotiation or classical-only fallback. The revised synchronization mode uses distinct authenticated wire-profile identifiers and rejects incompatible peers.

> This repository contains the **DUPLEX** variant of QSMP: a mutual authentication model designed for peer-to-peer and high-security client-server deployments with SHA3-512 processing and 512-bit session-key material; asymmetric security strength depends on the configured KEM and signature parameter sets.  
> The **SIMPLEX** (one-way trust, optimised throughput) variant is maintained in a [separate repository](https://github.com/QRCS-CORP/QSMS).

---

> **Public proof of concept · Native C library and tests**  
> [Implementation Assurance](Assurance/README.md) · [Protocol test runner](Tests/README.md) · [Specification](docs/pdf/qsmp_specification.pdf) · [Doxygen](docs/index.html)  
> The Assurance catalogue contains source-matched Linux execution logs, manifests and open design/platform qualification gates. The corresponding private QSMDE SDK development project shares the native protocol core; its stable SDK interface, language wrappers and distribution package are separate development deliverables.


> **Shared protocol source and native tests.** The native protocol source and common test harnesses are shared with the QSMDE development project; FrodoKEM-SHAKE and HQC are included in both editions. [Assurance](Assurance/README.md) records fresh test receipts and independent release gates. The commercial SDK is intended to add integration facilities, not a separate algorithm list.

## Current qualified scope

**Windows MSVC x64 in-memory: PASS** (16/16 CTests, all twelve Frodo/HQC profiles plus legacy) and **Linux GCC scalar representative: PASS** (10/10 groups). [Executed Assurance](Assurance/Components/Protocol/QSMP-06-CI-Qualification/README.md) | [Native quick start](Documentation/QUICKSTART.md) | [Release boundaries](Documentation/RELEASE-STATUS.md). Live Windows sockets, overlapping ratchets and commercial distribution remain outside this tested scope.

## Documentation

| Resource | Description |
|---|---|
| [Help Documentation](https://qrcs-corp.github.io/QSMD/) | Full API and usage reference |
| [Summary Document](docs/pdf/qsmp_summary.pdf) | Published overview and design rationale |
| [Protocol Specification](docs/pdf/qsmp_specification.pdf) | Published specification; revised synchronization details need reconciliation |
| [Formal Analysis](docs/pdf/qsmp_formal.pdf) | Existing formal analysis, not proof of every revised wire profile |

---

## Overview

QSMP DUPLEX establishes a bidirectional authenticated encryption tunnel with 512-bit session-key material between a client and server using a **mutual trust model**: both parties hold long-term signing key pairs, and each verifies the other's public verification key — distributed out-of-band prior to connection — before any secret is encapsulated. Two independent shared secrets are derived from two separate KEM exchanges, and session keys are derived from both secrets combined with a rolling transcript hash. The complete handshake completes in **five passes** with no session tickets, no certificate chains, and no runtime cipher negotiation. 

The native proof-of-concept protocol core is self-contained; the separately licensed commercial SDK has additional integration and release-qualification requirements. All cryptographic parameters are fixed at compile time for a given configuration, eliminating downgrade attacks and cipher-suite confusion by construction. 

### Key Properties

- **Post-quantum algorithms** — standardized ML-KEM, ML-DSA and SLH-DSA parameter sets are supported; Classic McEliece is an additional non-FIPS KEM family
- **Mutual authentication** — both client and server hold long-term signing key pairs; each verifies the other's identity before any encapsulation occurs
- **Dual-secret key derivation** — session keys are derived from two independent KEM-encapsulated secrets combined with the transcript hash, providing defence in depth against single-primitive compromise
- **512-bit key material** — SHA3-512 transcript hashing and 64-byte session keys; this does not assert 512-bit NIST post-quantum security
- **Transcript binding** — session keys are derived from a rolling SHA3-512 hash of every exchanged message, cryptographically committing them to the complete handshake history
- **Explicit key confirmation** — both parties independently encrypt the transcript hash and exchange it as the final handshake step; the session is not established unless both transcripts match exactly
- **Forward secrecy** — symmetric ratchet via cSHAKE-512 refreshes session keys on demand without a new asymmetric exchange
- **Asymmetric ratchet** — fresh post-quantum encapsulation material refreshes traffic secrets. The opt-in synchronized owner also coordinates peer-origin requests and confirms each new epoch; the legacy direct API remains a separate compatibility mode.
- **Anti-replay protection** — per-packet sequence counters and UTC timestamp validation on every received message
- **Explicit wire revision** — no runtime algorithm negotiation or fallback; revised wire profiles use authenticated compatibility checks
- **QRCS engineering standard** — MISRA-adjacent practices without a claim of certified MISRA compliance

---

## Cryptographic Primitives

QSMD uses ML-KEM, ML-DSA and SLH-DSA alongside QRCS cryptographic constructions and Classic McEliece. The applicable standardization status depends on the algorithm: Classic McEliece is not a FIPS 203 KEM.

### Key Encapsulation (KEM)

| Algorithm | NIST Security Level | Standard |
|---|---|---|
| ML-KEM (Kyber) | 1 / 3 / 5 | NIST FIPS 203 (standard parameter sets) |
| FrodoKEM-SHAKE | 1 / 3 / 5 | Additional SHAKE KEM family, not a FIPS KEM standard |
| HQC | 1 / 3 / 5 | Additional KEM family with separate standardization status |
| Classic McEliece | 1 / 3 / 5 and extended configurations | Non-FIPS KEM |

Each handshake performs two independent KEM exchanges — one from each peer — producing two separate shared secrets. Both secrets are combined with the session transcript hash to derive the final session keys. A fresh ephemeral encapsulation key pair is generated by each party for its respective exchange, and all private keys are destroyed immediately after decapsulation.

### Digital Signatures

| Algorithm | NIST Security Level | Standard |
|---|---|---|
| ML-DSA (Dilithium) | 2 / 3 / 5 | NIST FIPS 204 |
| SLH-DSA (SPHINCS+) | 1 / 3 / 5 (SHAKE s profiles) | NIST FIPS 205 |

Both parties sign their ephemeral public encapsulation keys during the handshake. Each party verifies the peer's signature against the pre-distributed public verification key before accepting the encapsulation key. This ensures that neither party can be substituted by an active attacker, even if network traffic is fully controlled.

> The preferred pairing depends on the threat model, message size, memory budget and measured platform performance. Avoid treating any KEM/signature combination as universally optimal.

### Supported Algorithm Combinations — QSMD Duplex

Mutually authenticated Duplex: two independently encapsulated secrets, SHA3-512/cSHAKE-512 derivation and coordinated symmetric or asymmetric ratcheting. The category of the authenticated exchange is limited by its
selected KEM and signature configuration; the 256/512-bit internal hash and
session-key sizes are not themselves NIST security-category ratings.

**Legacy profiles** (compile-time-selected compatibility configurations):

| Key encapsulation | Supported family/levels | Authentication signature |
|---|---|---|
| ML-KEM | ML-KEM-512, -768, -1024; legacy extended parameter choices where supported | ML-DSA |
| Classic McEliece | 3488, 4608, 6688; additional legacy extended parameter choices | ML-DSA or SLH-DSA |

**Extended synchronized profiles** (identical in public and SDK protocol libraries):

| Target KEM category | FrodoKEM-SHAKE | HQC | Signature options for either KEM |
|---|---|---|---|
| **1** | FrodoKEM-640 | HQC-128 | ML-DSA-44 or SLH-DSA-SHAKE-128s |
| **3** | FrodoKEM-976 | HQC-192 | ML-DSA-65 or SLH-DSA-SHAKE-192s |
| **5** | FrodoKEM-1344 | HQC-256 | ML-DSA-87 or SLH-DSA-SHAKE-256s |

The extended table describes **12 explicit KEM/signature combinations**: three
security categories × two KEM families × two signature families. For source compatibility, the selectors remain `-DQSMD_PRIVATE_PROFILE=1..12`
(legacy spelling) together with `-DQSMD_RATCHET_SYNC_INTEGRATION`.
Both endpoints must compile the same selection and synchronized wire revision.
These profiles are no longer exclusive to the SDK. **ML-DSA-44 is category 2**;
using it with a category-1 KEM does not imply the full session has category 2.
FrodoKEM and HQC should not be described as FIPS-validated merely because
ML-DSA/SLH-DSA and some other PQC primitives have FIPS specifications.

### Symmetric AEAD Cipher

| Cipher | Construction | Authentication |
|---|---|---|
| **RCS** (Rijndael Cryptographic Stream) | Wide-block Rijndael, 256-bit state, increased rounds, strengthened key schedule | KMAC or QMAC (post-quantum secure) |

RCS operates on a 256-bit wide Rijndael state with a cryptographically strengthened key schedule. Authentication is integrated natively via post-quantum secure KMAC or QMAC, with the serialised packet header included as associated data on every packet.

### Hash and Key Derivation

| Primitive | Algorithm | Purpose |
|---|---|---|
| Hash | SHA3-512 | Transcript hashing, public key binding |
| KDF | cSHAKE-512 | Session key derivation, symmetric ratchet |
| Entropy | ACP | RDRAND + system state, hashed with SHAKE-512 |

---

## Key Exchange Protocol

The QSMP DUPLEX handshake is a five-pass mutually authenticated key exchange. Both parties hold long-term signing key pairs. Each party's public verification key is distributed to the other out-of-band prior to connection.

### Trust Model
```
Key Distribution (out-of-band, both directions)
        │
        │  Client generates signing keypair.  Server generates signing keypair.
        │  Each distributes their public verification key to the other.
        ▼
    Client ──── sends verkey_C ────► Server
    Server ──── sends verkey_S ────► Client
        │
        │  During handshake:
        │  Client verifies Server's signature using verkey_S
        │  Server verifies Client's signature using verkey_C
```

### Exchange Sequence
```
Legend:
  C        = Client
  S        = Server
  H        = SHA3-512
  KEM      = Key Encapsulation Mechanism
  SIG      = ML-DSA or SLH-DSA Signature
  cSHAKE   = Customizable SHAKE-512 KDF
  sch      = Rolling transcript hash
  pk_s     = Server ephemeral public encapsulation key
  pk_c     = Client ephemeral public encapsulation key
  cpta     = Ciphertext from client encapsulation (secret seca)
  cptb     = Ciphertext from server encapsulation (secret secb)
  kid      = Key identifier
  cfg      = Configuration string
  pvka     = Client public verification key
  pvkb     = Server public verification key
  sph      = Serialized packet header (includes UTC timestamp)

Pass 1  C → S :  kid || cfg || Ssk_C(H(kid || cfg || sph))
                 sch₁ = H(cfg || pvka || pvkb)
                 sch₁ = H(sch₁ || H(kid || cfg || sph))

Pass 2  S → C :  Ssk_S(H(pk_s || sph)) || pk_s
                 sch₂ = H(sch₁ || H(pk_s || sph))

Pass 3  C → S :  cpta || pk_c || Ssk_C(H(pk_c || cpta || sph))
                 seca = KEM_Encaps(pk_s)
                 sch₃ = H(sch₂ || H(pk_c || cpta || sph))

Pass 4  S → C :  Ssk_S(H(cptb || sph)) || cptb
                 seca = KEM_Decaps(cpta)
                 secb = KEM_Encaps(pk_c)
                 k1, k2, n1, n2 = cSHAKE(seca || secb || sch₃)
                 sch₄ = H(sch₃ || H(cptb || sph))

Pass 5  C → S :  Ek1(sch₄)    [establish request: client encrypts transcript hash]
        S → C :  Ek2(sch₄)    [establish response: server encrypts transcript hash]
                 Session established only if both decrypted hashes match exactly
```

### Ratchet System

After session establishment, both parties may refresh session keys on demand without terminating the connection.

```
Symmetric Ratchet (always available):
  new_keys = cSHAKE-512(ratchet_token, current_ratchet_key, cfg)
  Both TX and RX cipher instances are reinitialized atomically.

Asymmetric Ratchet (legacy compilation when QSMD_ASYMMETRIC_RATCHET is defined):
  Initiator generates fresh KEM keypair, signs and sends the public key.
  Responder encapsulates a new secret, signs and sends the ciphertext.
  Initiator decapsulates the secret.
  Both parties inject the new secret into the symmetric ratchet.
  Ephemeral keys are securely erased immediately after use.
```

---

## Build Requirements

| Platform | Toolchain |
|---|---|
| Windows | Visual Studio 2022 or newer |
| macOS | Clang via Xcode or Homebrew |
| Linux | GCC or Clang (C11-capable) |
| Dependency | [QSC Library](https://github.com/QRCS-CORP/QSC) |

---

### Windows (MSVC)

The **public distribution contains the QSMD native library and tests**. The former interactive Sender/Listener projects have been removed from the public project and must not be treated as prerequisites. Build QSC first and then the protocol library, using consistent preprocessor definitions, structure layouts and instruction-set settings across the dependency and consumers.

1. Use Visual Studio 2022 or a compatible MSVC C toolchain.
2. Configure QSC and QSMD for the same architecture and compatible ISA flags in Debug and Release.
3. Build the native library; run the source-matched tests through the supplied qualification runner where supported.
4. Record compiler identity, flags, QSC commit/archive identity, and test results in [Assurance](Assurance/README.md).

**Windows/MSVC in-memory native tests are now recorded separately in QSMP-06.** Do not represent the historical interactive-console walkthroughs as current public examples.

#### Native protocol test (source-matched)

The current test entry point is [Tests/README.md](Tests/README.md). Run tests against the source and QSC dependency version identified by the Assurance manifest; a successful build or an empty CTest run is not a test pass. The Windows CTest run is recorded in the [current Assurance campaign](Assurance/Components/Protocol/QSMP-06-CI-Qualification/README.md); Linux/POSIX live test evidence remains distinct.

---

### macOS / Linux (native source and historical IDE projects)

The source is portable C, and the current reproducer uses GCC/Clang on Linux with an explicitly constructed QSC static dependency. Use the repository-root CMake build and native test guide for current evaluation. Historical IDE project metadata is not a current qualification entry point.

The current Linux qualification commands and supported flags are documented in [Tests/README.md](Tests/README.md). macOS and ARM qualification require distinct execution evidence. The compiler flags below are a reference for deliberate ISA-specific builds, not a recommendation to enable every instruction set on every host.

#### Compiler Flag Reference

**AVX (256-bit FP/SIMD)**
```
-msse2 -mavx -maes -mpclmul -mrdrnd -mbmi2
```
| Flag | Purpose |
|---|---|
| `-msse2` | Baseline x86_64 SSE2 |
| `-mavx` | 256-bit FP/SIMD |
| `-maes` | AES-NI hardware acceleration |
| `-mpclmul` | Carry-less multiply (GHASH) |
| `-mrdrnd` | RDRAND hardware RNG |
| `-mbmi2` | Bit manipulation (PEXT/PDEP) |

**AVX2 (256-bit integer SIMD)**
```
-msse2 -mavx -mavx2 -maes -mpclmul -mrdrnd -mbmi2
```
| Flag | Purpose |
|---|---|
| `-mavx2` | 256-bit integer and FP SIMD |
| *(others as above)* | |

**AVX-512 (512-bit SIMD)**
```
-msse2 -mavx -mavx2 -mavx512f -mavx512bw -mvaes -maes -mpclmul -mrdrnd -mbmi2
```
| Flag | Purpose |
|---|---|
| `-mavx512f` | 512-bit Foundation instructions |
| `-mavx512bw` | 512-bit byte/word integer operations |
| `-mvaes` | Vector-AES in 512-bit registers |
| *(others as above)* | |

---

## Native regression tests and engineering Assurance

The 13 native C/header files and ten common native test/build files match the corresponding development edition; this public repository also contains supplemental protocol assurance harnesses. Tests in the public edition cover the same legacy, synchronized and extended Frodo/HQC paths. Historical SDK-candidate test records retain their original provenance; fresh public-source executions appear separately in [Assurance/SHARED-CORE.md](Assurance/SHARED-CORE.md).

**QSMD is the public research and proof-of-concept protocol implementation**, separate from the [QSMDE commercial SDK](https://github.com/QRCS-CORP/QSMDE). The **same 12 FrodoKEM-SHAKE/HQC profiles** are available in this public implementation and the QSMDE protocol library. The planned commercial SDK integration surface and distribution are distinct from the public protocol core.

The opt-in `QSMD_RATCHET_SYNC_INTEGRATION` configuration provides a native synchronized connection owner for authenticated ratchet transitions. It preserves the established authentication and KDF constructions while coordinating the old-key drain boundary and confirming possession of the new traffic keys. Duplex supports both symmetric and asymmetric synchronized rekeys, including authenticated control fragmentation for supported oversized McEliece key records. Revised wire identifiers and compatibility must be configured consistently on both peers; the former interactive console projects are not part of this public repository.

| Component | Location | Purpose |
|---|---|---|
| Protocol source | [Source/QSMD/](Source/QSMD/) | Native implementation and compile-time selection |
| Native regression tests | [Tests/README.md](Tests/README.md) | Named tests, execution runner and reproductions |
| Assurance catalogue | [Assurance/README.md](Assurance/README.md) | Source/dependency revisions, raw logs, checksums, results and open claims |
| Public implementation | [Native library](Source/QSMD/) | The public distribution has no Sender/Listener console projects |

**Current public-source qualification (Linux x86-64, QSC(8)):** GCC **69/69 groups** across the legacy/synchronized cases and full 12-profile matrix; GCC protocol/test sanitizers **10/10**; representative Clang **10/10**. These are executed results, with exact commands, dependency fingerprints and raw logs retained in [Public profile parity evidence](Assurance/Components/Protocol/QSMP-Public-Profile-Parity/README.md). They do not establish formal proof or complete platform acceptance.

The Linux source-matched qualification runner is available after applying the matching Tests and Assurance repository overlays and supplying a compatible QSC source checkout:

```bash
bash Tests/build-qsc-linux.sh <QSC_SOURCE_DIR> build/qsc gcc
python3 Tests/run-native.py --repo . --qsc-include <QSC_SOURCE_DIR> \
  --qsc-library build/qsc/libqsc8.a --out build/native-assurance \
  --profiles all
```

For the staged source and uploaded QSC(8) dependency, Linux x86-64 scalar evidence records **6/6 functional groups** and **6/6 protocol/test sanitizer groups**. The linked QSC dependency was not fully sanitizer-instrumented. These are executed native engineering tests, not Windows/MSVC or production-release acceptance, and not a proof of security for the revised wire protocol. The [Assurance catalogue](Assurance/README.md) records the actual tool, source identity, test method and remaining scope. Published protocol PDFs and generated Doxygen require revision correspondence review for later synchronized-wire changes.

---

## Cryptographic Dependencies

QSMP DUPLEX depends on the [QSC Cryptographic Library](https://github.com/QRCS-CORP/QSC) for all underlying cryptographic operations, including post-quantum primitives, symmetric ciphers, hash functions, and random number generation.

---

## Related Repositories

| Repository | Description |
|---|---|
| [QSMP SIMPLEX](https://github.com/QRCS-CORP/QSMS) | One-way trust variant optimised for high-performance client-server deployments |
| [QSC Library](https://github.com/QRCS-CORP/QSC) | Underlying cryptographic primitive library |
| [QSTP](https://github.com/QRCS-CORP/QSTP) | Root-anchored tunneling protocol with certificate-based server identity |

---

## Engineering review

See the [integrated engineering review](Assurance/EngineeringReview.md) for verified native qualification and the current distribution scope.

## License

> **Investment Inquiries:**  
> QRCS is currently seeking a corporate investor for this technology. Parties interested in licensing or investment are invited to contact us at [contact@qrcscorp.ca](mailto:contact@qrcscorp.ca) or visit [https://www.qrcscorp.ca](https://www.qrcscorp.ca) for a full inventory of our products and services.

> **Patent Notice:**  
> One or more patent applications (provisional and/or non-provisional) covering aspects of this software have been filed with the United States Patent and Trademark Office (USPTO). Unauthorized use may result in patent infringement liability.

**License and Use Notice (2025–2026)**

This repository contains cryptographic reference implementations, test code, and supporting materials published by Quantum Resistant Cryptographic Solutions Corporation (QRCS) for the purposes of public review, cryptographic analysis, interoperability testing, and evaluation.

All source code and materials in this repository are provided under the **Quantum Resistant Cryptographic Solutions Public Research and Evaluation License (QRCS-PREL), 2025–2026**, unless explicitly stated otherwise.

This license permits non-commercial research, evaluation, and testing use only. It does not permit production deployment, operational use, or incorporation into any commercial product or service without a separate written agreement executed with QRCS.

The public availability of this repository is intentional and is provided to support cryptographic transparency, independent security assessment, and compliance with applicable cryptographic publication and export regulations.

Commercial use, production deployment, supported builds, certified implementations, and integration into products or services require a separate commercial license and support agreement.

For licensing inquiries, supported implementations, or commercial use, contact: [licensing@qrcscorp.ca](mailto:licensing@qrcscorp.ca)

*Quantum Resistant Cryptographic Solutions Corporation, 2026. All rights reserved.*
