# QSMD | Public protocol qualification and release boundaries

**Distribution:** public Duplex proof of concept under QRCS-PREL, not an authorized production or certified distribution.

| Gate | Result | Evidence |
|---|---|---|
| Source/QSMD and Tests parity with QSMDE | 13 native C/header and 10 common test/build paths reconciled; see [engineering review](../Assurance/EngineeringReview.md) | [CI receipt](../Assurance/Components/Protocol/QSMP-06-CI-Qualification/Results/ci-receipts.json) |
| Windows MSVC x64 in-memory | PASS; 13 distinct configurations, 16/16 CTest executions | [Windows summary](../Assurance/Components/Protocol/QSMP-06-CI-Qualification/Results/windows-msvc-x64.log) |
| Linux GCC scalar representative | PASS; 10/10 functional groups | [Linux log](../Assurance/Components/Protocol/QSMP-06-CI-Qualification/Results/linux-gcc-x64.log) |
| Historical Linux complete 12-profile matrix | Recorded 69/69 groups; separate earlier source campaign | [Historical records](../Assurance/Components/Protocol/QSMP-Public-Profile-Parity/README.md) |
| Windows live IPv4/IPv6, concurrent/responder-origin ratchets and teardown | OPEN | [Applicability](../Assurance/applicability.json) |
| ARM64, cross-host, full dependency sanitizer, parser fuzz and updated-wire formal analysis | OPEN | [Applicability](../Assurance/applicability.json) |

The generated Doxygen and formal/specification PDFs may predate synchronized profile changes and must be reconciled before claiming normative coverage of the revised wire behaviour.

## Engineering review

[Integrated engineering review](../Assurance/EngineeringReview.md) records the current native qualification and source comparison. The earlier CI receipt remains a record of its original baseline.
