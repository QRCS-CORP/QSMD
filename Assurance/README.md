# QSMD assurance

The QSMP Duplex implementation passed **6 of 6 repair regression groups** and **three bounded packet assertions**. The [hosted job](https://github.com/QRCS-CORP/QSMD/actions/runs/52055006802/job/160954653164) used a source tree that matches all 15 files in [Source/QSMD](https://github.com/QRCS-CORP/QSMD/tree/f0637ef9009b4b342aa22b0792c4a98fb215b60b/Source/QSMD). QRCS accepted the named checks for the recorded configuration on 26 December 2026 under QRCS-PSAAS-1.1.

[Source identity](source-identity.json) · [Results](Components/Protocol/QSMP-PA-03/Results/README.md) · [Campaign register](campaign.json) · [Evidence catalogue](Components/Protocol/README.md)

## Protocol and trust boundary

Both endpoints authenticate their peer. Each endpoint depends on a trusted association between the peer identity and its verification key. The exchange establishes session keys. The transport processes framed messages and tracks receive state for each session. An active network peer can present malformed headers, repeat packets or interrupt delivery. The implementation must reject invalid input before committing a receive-state change. Trusted key provisioning, endpoint integrity and the memory supplied by native callers remain external assumptions.

In synchronized mode, peers can update traffic keys through symmetric or asymmetric exchanges. The baseline includes a separate responder fixture for profile 12.

## Integrated behavior

| Finding | Result | Evidence |
|---|---|---|
| F06 · Logger input | Empty and oversized messages return false and leave the log length unchanged. Valid writes and disabled logging retain their tested behavior. | [Logger source](https://github.com/QRCS-CORP/QSMD/blob/f0637ef9009b4b342aa22b0792c4a98fb215b60b/Source/QSMD/logger.c) |
| F08 · Receive sequence | With the counter exhausted, a valid header returns `qsmd_error_channel_down` and preserves receive state. | [Packet source](https://github.com/QRCS-CORP/QSMD/blob/f0637ef9009b4b342aa22b0792c4a98fb215b60b/Source/QSMD/qsmd.c) |
| F01 · Caller buffer sizes | The exact-extent round trip passed. Callers must supply a readable header and the full declared payload, with sufficient destination capacity. The broader API decision remains open. | [Interface](https://github.com/QRCS-CORP/QSMD/blob/f0637ef9009b4b342aa22b0792c4a98fb215b60b/Source/QSMD/qsmd.h) |

F02 was resolved before integration. The four obsolete Simplex declarations were already absent from the Duplex client header.

The [engineering review](EngineeringReview.md) records the integration boundary. Both outcomes of every changed condition were observed in the repair fixture. The [register](campaign.json) records the counts under `pa04.changed_conditions`.

## Execution and coverage

The [repair job](Components/Protocol/QSMP-PA-03/README.md) used Ubuntu 24.04 x86-64, Clang 18.1.3 and the synchronized default debug configuration. AddressSanitizer, UndefinedBehaviorSanitizer and LeakSanitizer reported no diagnostics in the auxiliary log. The earlier [native baseline](Components/Protocol/QSMP-PA-02/README.md) passed six hosted jobs. Five separate preflight controls established tool integration.

| LLVM measurement | Lines covered | Branches covered |
|---|---:|---:|
| [Baseline](Components/Protocol/QSMP-PA-02/Results/coverage.json) | 2,053/4,005 (51.26%) | 552/1,432 (38.55%) |
| [Repair fixture](Components/Protocol/QSMP-PA-03/Results/repairs.json) | 333/3,966 (8.40%) | 84/1,324 (6.34%) |

The measurements use different source revisions and workloads. Each row has its own denominator. Whole-suite coverage against the 95% line and 90% branch targets remains open, including the feasibility review for unexercised paths.

## Formal and dependency evidence

CBMC 6.6.0 verified timestamp validity, handshake header acceptance and the receive counter update in one bounded harness. Its 986 generated properties include the three named assertions. The [protocol specification](../docs/pdf/qsmp_specification.pdf), [formal description](../docs/pdf/qsmp_formal.pdf) and [symbolic model](../Tests/Assurance/qsmp-current.spthy) provide the design references. Tamarin parsed 10 lemma declarations. Proof and non-vacuity remain open. The model still requires specification and implementation correspondence, reachable traces and reviewed proofs across applicable synchronization, fragmentation and extended profiles.

The [QSC dependency](https://github.com/QRCS-CORP/QSC/tree/1a84e4d21b39bca680b08a7ce67c4ed185c7426b) supplies the cryptographic primitives. The [dependency map](dependency-map.json) compares that revision with the [component assurance catalogue](https://github.com/QRCS-CORP/QSC/blob/afa3f060f58397181ecb115b35e7ce38d414e0d4/Assurance/README.md). Differences in the Kyber and Dilithium implementation files limit automatic inheritance. Classic McEliece has a separate configuration boundary.

## Acceptance and verification

The [claims](claims.json) and [applicability record](applicability.json) define scoped acceptance. The source and design review, adverse lifecycle cases, independent endpoint evidence and platform coverage remain incomplete. The timing preflight collected no samples. Binary observations apply only to the recorded builds. Historical platform results remain tied to the recorded builds. [Shared-core reuse](SHARED-CORE.md) requires matching source and configuration.

At the published revision, verify the [checksums](SHA256SUMS) and compare the Git tree below with `10d3fd017016098ff52a4b9fa70e907131962296`. The [source record](source-identity.json) gives each file's length, Git blob and SHA-256 digest. These commands inspect existing data only.

```sh
(cd Assurance && sha256sum -c SHA256SUMS)
git rev-parse HEAD:Source/QSMD
```

The [catalogue](index.json) links the archived records. The [campaign register](campaign.json) links the frozen inputs and compiler settings to job receipts, artifact identifiers and retention records. QRCS retains the underlying archives independently of GitHub download availability.
