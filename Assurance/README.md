# QSMD assurance

The QSMP Duplex implementation passed **6 of 6 repair regression groups** and **three bounded packet assertions**. The [hosted job](https://github.com/QRCS-CORP/QSMD/actions/runs/52055006802/job/160954653164) used a source tree that matches all 15 files in [Source/QSMD](https://github.com/QRCS-CORP/QSMD/tree/f0637ef9009b4b342aa22b0792c4a98fb215b60b/Source/QSMD). The [endpoint job](https://github.com/QRCS-CORP/QSMD/actions/runs/52145247728/job/161243263951) passed **six distinct groups** on the same production tree.

QRCS accepted these results for their recorded configurations under QRCS-PSAAS-1.1. Public execution closed on 27 December 2026. **Full qualification remains blocked.**

[Source identity](source-identity.json) · [Repair results](Components/Protocol/QSMP-PA-03/Results/README.md) · [Endpoints](Components/Protocol/QSMP-Public/Results/endpoints.json) · [Reachability](Components/Protocol/QSMP-Public/Results/reachability.json) · [Campaign register](campaign.json) · [Evidence catalogue](Components/Protocol/README.md)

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

The contract review covered 102 definition sites in 13 production files. The same reviewer challenged the conclusions. The design review still needs to reconcile Table 5.8 and section 10.4 of the specification with the native control values for synchronized updates (`0x15`) and optional fragments (`0x16`), including simultaneous requests, draining, confirmation and abort.

## Execution and coverage

The [repair job](Components/Protocol/QSMP-PA-03/README.md) used Ubuntu 24.04 x86-64, Clang 18.1.3 and the synchronized default debug configuration. AddressSanitizer, UndefinedBehaviorSanitizer and LeakSanitizer reported no diagnostics in the auxiliary log. The earlier [native baseline](Components/Protocol/QSMP-PA-02/README.md) passed six hosted jobs. Five separate preflight controls established tool integration.

Two processes running the same implementation exercised IPv4 and IPv6 loopback. Both roles handled two allocation failures and used fresh connections to exchange authenticated data across a symmetric key update. The initiator also handled end of stream and timeout during a partial header. The [endpoint receipt](Components/Protocol/QSMP-Public/Results/endpoints.json) counts the four shared groups once. The sanitizer logs recorded no address, undefined behavior or leak diagnostics.

| LLVM measurement | Lines covered | Branches covered |
|---|---:|---:|
| [Baseline](Components/Protocol/QSMP-PA-02/Results/coverage.json) | 2,053/4,005 (51.26%) | 552/1,432 (38.55%) |
| [Repair fixture](Components/Protocol/QSMP-PA-03/Results/repairs.json) | 333/3,966 (8.40%) | 84/1,324 (6.34%) |
| [Endpoints](Components/Protocol/QSMP-Public/Results/endpoints.json) | 1,520/3,947 (38.51%) | 409/1,316 (31.08%) |

The workloads have different source or instrumentation mappings. Each row retains its own denominator. Across 95 functions with matching C mappings in the repair and endpoint profiles, 835 of 1,298 primary branch outcomes remained unobserved. The feasibility review approved no exclusions. The 95% line and 90% branch targets remain unmet.

## Formal and dependency evidence

CBMC 6.6.0 verified timestamp validity, handshake header acceptance and the receive counter update in one bounded harness. Its 986 generated properties include the three named assertions. The [protocol specification](../docs/pdf/qsmp_specification.pdf), [formal description](../docs/pdf/qsmp_formal.pdf) and [symbolic model](../Tests/Assurance/qsmp-current.spthy) provide the design references. Tamarin parsed 10 lemma declarations.

The [final public job](https://github.com/QRCS-CORP/QSMD/actions/runs/52167153339/job/161313489006) used Tamarin 1.10.0 and Maude 3.5 on the unchanged model. It selected only the positive reachability declarations below. Each search had a 900-second limit and a 10 GiB heap cap. Elapsed time includes the runner’s wait for process exit.

| Declaration | Result | Elapsed seconds |
|---|---|---:|
| `handshake_reachable` | Time limit reached | 901 |
| `synchronized_reachable` | Time limit reached | 901 |
| `asymmetric_reachable` | Time limit reached | 901 |

The [reachability record](Components/Protocol/QSMP-Public/Results/reachability.json) contains the input hashes, command arguments, exit codes and checkpoint digests. Tamarin verified 0 of 3 selected reachability declarations. Formal acceptance remains open. A resource limit leaves a declaration unresolved. The model still requires correspondence with the specification and implementation, non-vacuity review and proofs across applicable profiles.

The [QSC dependency](https://github.com/QRCS-CORP/QSC/tree/1a84e4d21b39bca680b08a7ce67c4ed185c7426b) supplies the cryptographic primitives. The [dependency map](dependency-map.json) compares that revision with the [component assurance catalogue](https://github.com/QRCS-CORP/QSC/blob/afa3f060f58397181ecb115b35e7ce38d414e0d4/Assurance/README.md). Differences in the Kyber and Dilithium implementation files limit automatic inheritance. Classic McEliece has a separate configuration boundary.

## Acceptance and verification

The [claims](claims.json) and [applicability record](applicability.json) define scoped acceptance. Two decisions remain with the owner. F01 concerns callers that must supply a 21-byte header, the declared payload and enough writable space. The endpoint job ran from a branch push in place of the planned tag. Its protected inputs and job definitions matched. The launch exception remains open.

The parser campaign ran for 1,801 seconds. The authenticated state target used a 10-second preflight budget against 1,800 seconds. Repeated ownership, interrupted operations, interactions between live endpoints and wider state and lifetime checks remain open. The timing preflight collected no samples. Binary and platform results apply only to the recorded builds. Independent peer, cross-host and broader instruction set coverage remain open. [Shared-core reuse](SHARED-CORE.md) requires matching source and configuration.

At the published revision, verify the [checksums](SHA256SUMS) and compare the Git tree below with `10d3fd017016098ff52a4b9fa70e907131962296`. The [source record](source-identity.json) gives each file's length, Git blob and SHA-256 digest. These commands inspect existing data only.

```sh
(cd Assurance && sha256sum -c SHA256SUMS)
git rev-parse HEAD:Source/QSMD
```

The [catalogue](index.json) links the archived records. The [campaign register](campaign.json) links the frozen inputs and compiler settings to job receipts, artifact identifiers and retention records. QRCS retains the underlying archives independently of GitHub download availability.
