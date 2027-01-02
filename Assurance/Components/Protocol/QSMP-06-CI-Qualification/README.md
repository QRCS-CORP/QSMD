# QSMD historical native CI qualification

QSMP Duplex uses two peers that authenticate each other. This earlier comparison asked whether the same protocol code worked in two environments. Windows checked key exchange, credential encoding and invalid input in memory. The four batches each included the legacy build, so 16 successful executions represent 13 configurations.

Linux passed two legacy groups, four synchronized groups and four profile 1 groups. The Linux network cases apply to the recorded host. The file comparison describes the revisions in the [receipt](Results/ci-receipts.json). See the [assessment](../../../README.md) for the integrated implementation.

The [recorded revision](https://github.com/QRCS-CORP/QSMD/commit/72705ed64d5d2d63bd663bb72962f8aebdcc934c) used [QSC 1a84e4d21b39](https://github.com/QRCS-CORP/QSC/tree/1a84e4d21b39bca680b08a7ce67c4ed185c7426b). Windows exercised the in-memory interface. Linux exercised representative scalar groups.

| Gate | Verified result | Source |
|---|---|---|
| Windows Server 2022 MSVC x64 scalar | **Pass** · 16/16 CTest executions including legacy and 12 Frodo/HQC profiles | [GitHub Windows run](https://github.com/QRCS-CORP/QSMD/actions/runs/49020611212) |
| Ubuntu 24.04 GCC x86-64 scalar, representative | **Pass** · 10/10 functional groups, 0 failures/incomplete | [GitHub Linux run](https://github.com/QRCS-CORP/QSMD/actions/runs/49020611210) |
| Shared Source/QSMD and Tests vs QSMDE | **Pass** · 26 common Git blobs, 0 differences | [CI receipt](Results/ci-receipts.json) |

[Windows job summary](Results/windows-msvc-x64.log) | [Linux fixture lines](Results/linux-gcc-x64.log) | [Machine-readable CI identities](Results/ci-receipts.json)
