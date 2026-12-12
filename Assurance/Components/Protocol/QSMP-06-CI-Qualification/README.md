# QSMD: QSMP-06 native CI qualification

This is **implementation test evidence**, not formal proof, independent certification or commercial release approval.

| Gate | Verified result | Source |
|---|---|---|
| Windows Server 2022 MSVC x64 scalar | **PASS**: 16/16 CTest executions including legacy and 12 Frodo/HQC profiles | [GitHub Windows run](https://github.com/QRCS-CORP/QSMD/actions/runs/49020611212) |
| Ubuntu 24.04 GCC x86-64 scalar, representative | **PASS**: 10/10 functional groups, 0 failures/incomplete | [GitHub Linux run](https://github.com/QRCS-CORP/QSMD/actions/runs/49020611210) |
| Shared Source/QSMD and Tests vs QSMDE | **PASS**: 26 common Git blobs, 0 differences | [CI receipt](Results/ci-receipts.json) |

[Windows job summary](Results/windows-msvc-x64.log) | [Linux fixture lines](Results/linux-gcc-x64.log) | [Machine-readable CI identities](Results/ci-receipts.json)

QSC dependency: `1a84e4d21b39bca680b08a7ce67c4ed185c7426b`. Hosted logs are subject to GitHub Actions retention; the exact job/run identities are retained here. **Excluded**: Windows live network, concurrency, asymmetric ratchet against a live peer, extended teardown, all-dependency sanitizers, ARM/other ISA, full formal revised-wire security proof and commercial consumer acceptance.
