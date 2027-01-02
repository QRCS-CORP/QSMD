# QSMD assurance

The QSMP Duplex implementation passed **6 of 6 repair regression groups** and **three bounded packet assertions**. The [hosted job](https://github.com/QRCS-CORP/QSMD/actions/runs/52055006802/job/160954653164) used a source tree that matches all 15 files in [Source/QSMD](https://github.com/QRCS-CORP/QSMD/tree/f0637ef9009b4b342aa22b0792c4a98fb215b60b/Source/QSMD). The [endpoint job](https://github.com/QRCS-CORP/QSMD/actions/runs/52145247728/job/161243263951) passed **six distinct groups** on the same production tree.

**Engineering audit closed under scoped acceptance on 31 December 2026.** The QRCS project owner approved the [buffer contract and launch exception](#owner-decisions). The measured native results retain their 27 December acceptance under QRCS-PSAAS 1.1. The [initial key exchange](#initial-key-exchange) has a separate symbolic result of **3 of 5 declarations verified**. OpenAI Codex reconciled the retained records on 30 December 2026 against the QRCS Assurance Project Template. The [campaign register](campaign.json) preserves the original execution scope and qualification criteria.

[Source identity](source-identity.json) · [Repair results](Components/Protocol/QSMP-PA-03/Results/README.md) · [Endpoints](Components/Protocol/QSMP-Public/Results/endpoints.json) · [Earlier reachability](Components/Protocol/QSMP-Public/Results/reachability.json) · [Initial exchange](Components/Protocol/QSMP-Public/Results/initial-kex.json) · [Campaign register](campaign.json) · [Evidence catalogue](Components/Protocol/README.md)

## Protocol and trust boundary

QSMP Duplex carries encrypted messages in both directions. Each peer checks the other against a trusted verification key. Both peers contribute to the session keys. The client and server each send a signed contribution. They use two encapsulated secrets to derive the session keys and confirm the exchange in both directions. See the [message sequence](../README.md#exchange-sequence) for the order and direction of each message.

A synchronized key update lets them change traffic keys while the connection stays open. The protocol also supports asymmetric updates. The baseline includes a separate responder fixture for profile 12.

### What the tests establish

A malformed header or an interrupted read can leave the receiver without a complete record. The tests distinguish a valid header that advances the sequence counter from rejection at its maximum value. The [repair fixture](Components/Protocol/QSMP-PA-03/Results/README.md) checked individual transitions. The [endpoint fixture](Components/Protocol/QSMP-Public/Results/endpoints.json) checked how two processes handled failures and exchanged data after changing keys.

The implementation relies on trusted key provisioning, intact endpoints and native callers that supply the required buffers. A peer can send malformed or repeated packets or interrupt delivery. The measurements cover specific examples. The [full criteria](applicability.json) also address concurrency, lifetime and replay.

## Integrated behavior

| Finding | Result | Evidence |
|---|---|---|
| F06 · Logger input | Empty and oversized messages return false and leave the log length unchanged. Valid writes and disabled logging retain their tested behavior. | [Logger source](https://github.com/QRCS-CORP/QSMD/blob/f0637ef9009b4b342aa22b0792c4a98fb215b60b/Source/QSMD/logger.c) |
| F08 · Receive sequence | With the counter exhausted, a valid header returns `qsmd_error_channel_down` and preserves receive state. | [Packet source](https://github.com/QRCS-CORP/QSMD/blob/f0637ef9009b4b342aa22b0792c4a98fb215b60b/Source/QSMD/qsmd.c) |
| F01 · Caller buffer sizes | The exact-extent round trip passed. The owner [approved the caller contract](#owner-decisions). | [Interface](https://github.com/QRCS-CORP/QSMD/blob/f0637ef9009b4b342aa22b0792c4a98fb215b60b/Source/QSMD/qsmd.h) |

F02 was resolved before integration. The four obsolete Simplex declarations were already absent from the Duplex client header.

The [engineering review](EngineeringReview.md) records the integration boundary. Both outcomes of every changed condition were observed in the repair fixture. The [register](campaign.json) records the counts under `pa04.changed_conditions`.

The contract review covered 102 definition sites in 13 production files. The same reviewer challenged the conclusions. The [diagnostic record](campaign.json) reports 20 Clang occurrences across 5 initializations overwritten before use. R36 tracks maintainability. The recorded CodeQL SARIF result count was zero.

## Wire correspondence

The [specification](../docs/pdf/qsmp_specification.pdf) gives conflicting assignments. In the packet flag table in section 5.11 (Table 5.8), `0x14` means symmetric request and `0xFF` means error. Section 10.4 assigns error to `0x14`. The [native header](https://github.com/QRCS-CORP/QSMD/blob/f0637ef9009b4b342aa22b0792c4a98fb215b60b/Source/QSMD/qsmd.h) agrees with section 10.4 on the error value. The measured builds use the following mapping.

| Native flag | Meaning in this edition |
|---|---|
| `0x10` / `0x11` | Asymmetric request and response values for Duplex |
| `0x12` / `0x13` / `0x14` | Symmetric request, reserved transfer request and error, respectively |
| `0x15` | Authenticated synchronization control, revision 2 |
| `0x16` | Fragmented asymmetric request on selected McEliece profiles, revision 3 |

The [synchronization contract](https://github.com/QRCS-CORP/QSMD/blob/f0637ef9009b4b342aa22b0792c4a98fb215b60b/Source/QSMD/ratchet_sync.h) distinguishes a pending request from a confirmed epoch. The coordinator orders the update, old traffic drains and the peers confirm the new keys before resuming. An abort terminates the session. Duplex also supports asymmetric updates. Only the designated McEliece profiles use `0x16` for fragmented requests (revision 3). The twelve FrodoKEM and HQC profiles use unfragmented controls. The endpoint receipt covers a symmetric update. General claims for simultaneous requests, interruption and recovery remain in the [applicability record](applicability.json). This mapping documents the recorded implementation without amending the specification.

## Execution and coverage

The [repair job](Components/Protocol/QSMP-PA-03/README.md) used Ubuntu 24.04 x86-64, Clang 18.1.3 and the synchronized default debug configuration. AddressSanitizer, UndefinedBehaviorSanitizer and LeakSanitizer reported no diagnostics in the auxiliary log. The parser processed 37,132,903 inputs in 1,801 seconds. The earlier [native baseline](Components/Protocol/QSMP-PA-02/README.md) passed six hosted jobs. Five separate preflight controls established tool integration.

Two Linux processes ran the same implementation on one host. The table accounts for all six passing groups.

| Situation | Expected behavior observed | Groups |
|---|---|---:|
| Allocation failed during connection or handshake admission | Both roles handled the failure and could use a fresh connection. | 2 |
| Fresh IPv4 and IPv6 sessions | Both peers exchanged authenticated data before and after a symmetric key change. | 2 |
| Only part of a header arrived | The initiator handled both end of stream and expiry of the read deadline. | 2 |

The [endpoint receipt](Components/Protocol/QSMP-Public/Results/endpoints.json) counts the four shared groups once. The sanitizer logs recorded no address, undefined behavior or leak diagnostics.

| LLVM measurement | Lines covered | Branches covered |
|---|---:|---:|
| [Baseline](Components/Protocol/QSMP-PA-02/Results/coverage.json) | 2,053/4,005 (51.26%) | 552/1,432 (38.55%) |
| [Repair fixture](Components/Protocol/QSMP-PA-03/Results/repairs.json) | 333/3,966 (8.40%) | 84/1,324 (6.34%) |
| [Endpoints](Components/Protocol/QSMP-Public/Results/endpoints.json) | 1,520/3,947 (38.51%) | 409/1,316 (31.08%) |

The workloads have different source or instrumentation mappings. Each row retains its own denominator. Across 95 functions with matching C mappings in the repair and endpoint profiles, 835 of 1,298 primary branch outcomes remained unobserved. The feasibility review approved no exclusions. The 95% line and 90% branch targets remain unmet.

## Formal and dependency evidence

CBMC 6.6.0 verified timestamp validity, handshake header acceptance and the receive counter update in one fixed-input harness at unwind five with unwinding assertions. Its 986 generated properties include the three named assertions. The [protocol specification](../docs/pdf/qsmp_specification.pdf), [formal description](../docs/pdf/qsmp_formal.pdf) and [symbolic model](../Tests/Assurance/qsmp-current.spthy) provide the design references. Tamarin parsed 10 lemma declarations.

### Earlier full model

The [full-model job](https://github.com/QRCS-CORP/QSMD/actions/runs/52167153339/job/161313489006) used Tamarin 1.10.0 and Maude 3.5 on the original model. It selected only the positive reachability declarations below. Each search had a 900-second limit and a 10 GiB heap cap. Elapsed time includes the runner’s wait for process exit.

| Declaration | Result | Elapsed seconds |
|---|---|---:|
| `handshake_reachable` | Time limit reached | 901 |
| `synchronized_reachable` | Time limit reached | 901 |
| `asymmetric_reachable` | Time limit reached | 901 |

The [original receipt](Components/Protocol/QSMP-Public/Results/reachability.json) retains each attempt and its checkpoints. All 3 searches were inconclusive. The narrower model below addresses a separate question.

## Initial key exchange

On 27 December 2026 (Eastern time), [job 161476360630](https://github.com/QRCS-CORP/QSMD/actions/runs/52217787566/job/161476360630) checked the exchange through confirmation. The [pinned workflow](https://github.com/QRCS-CORP/QSMD/blob/54a3ce7ef89c4aff362a97c096ff1f9e8c2d2237/.github/workflows/qsmp-initial-kex.yml) derived `initial-kex.spthy` from the [input model](https://github.com/QRCS-CORP/QSMD/blob/54a3ce7ef89c4aff362a97c096ff1f9e8c2d2237/Tests/Assurance/qsmp-current.spthy). Tamarin 1.10.0 and Maude 3.5 verified **3 of 5 declarations**. The hosted job concluded **failure** because two searches reached the 900-second limit. Neither timeout produced a verdict. The verified client authentication statement refers to the earlier `ClientKey` event, before final client acceptance.

| Declaration | Scope | Result and artifact ID |
|---|---|---|
| `handshake_reachable` | Matching server and client commitments in that order | Verified · 16 steps · 18018123781 |
| `server_authentication` | Client acceptance and the earlier server commitment | Inconclusive · time limit (exit 124) · 18020575033 |
| `client_authentication` | Server commitment and the earlier client key event | Verified · 116 steps · 18019033280 |
| `client_key_secrecy` | Secrecy of the modeled client key subject to the disclosure exceptions | Inconclusive · time limit (exit 124) · 18019398873 |
| `client_accept_once` | Uniqueness of the modeled client acceptance event | Verified · 12 steps · 18021205108 |

Authentication statements allow the specified earlier signing, ephemeral or session disclosures. The key secrecy statement permits the listed ephemeral and session disclosures at any time. The receipt preserves the exact predicates.

The witness uses `profile_a`. Server commitment precedes client commitment with 7 matching fields and a matching client key. The trace has no explicit disclosure event. The two abstract profile labels are symmetric in the model. Concrete builds retain their own parameters. The [receipt](Components/Protocol/QSMP-Public/Results/initial-kex.json) identifies the setup artifact, derived model digest, commands, bounds, solver logs, witness and individual checkpoint hashes. The [native exchange](https://github.com/QRCS-CORP/QSMD/blob/f0637ef9009b4b342aa22b0792c4a98fb215b60b/Source/QSMD/kex.c) is the implementation reference.

**FP-01** has scoped credit for initial exchange executability and non-vacuity. The combined QSMP assessment moves from 47 to 48 scoped entries and from 23 to 22 pending, with one inapplicable entry. These figures count the pair once. They are separate from the edition control counts in [the register](campaign.json). FP-02 through FP-06 retain their original wider dispositions. Credential selection, directional traffic keys, record replay and later epochs extend beyond the verified statements.

## Dependencies

The [QSC dependency](https://github.com/QRCS-CORP/QSC/tree/1a84e4d21b39bca680b08a7ce67c4ed185c7426b) supplies the cryptographic primitives. The [dependency map](dependency-map.json) compares that revision with the [component assurance catalogue](https://github.com/QRCS-CORP/QSC/blob/afa3f060f58397181ecb115b35e7ce38d414e0d4/Assurance/README.md). Differences in the Kyber and Dilithium implementation files limit automatic inheritance. Classic McEliece has a separate configuration boundary.

## Owner decisions

On 31 December 2026 the QRCS project owner closed the QSMP Duplex engineering audit and assurance reconciliation under scoped engineering acceptance.

- **F01 · Caller buffer contract approved.** The caller must supply a readable 21-byte header, the complete declared payload and sufficient writable destination space. The retained round trip passed with exactly those extents. The API and caller responsibilities are unchanged.
- **Endpoint launch exception approved.** [Job 161243263951](https://github.com/QRCS-CORP/QSMD/actions/runs/52145247728/job/161243263951) ran on a push to `assurance/qsmp-residual-execution-01` in place of the planned tag. The protected inputs and job definitions matched the frozen plan. The approval covers this endpoint launch in run [52145247728](https://github.com/QRCS-CORP/QSMD/actions/runs/52145247728) only. The [execution record](Components/Protocol/QSMP-Public/Results/endpoints.json) preserves the revision, artifact digest and six passing groups.

The decision leaves the separate reachability verdicts and full qualification gates unchanged. No risk waiver or commercial release approval was granted. No additional execution was needed.

## Qualification boundaries

The parser ran for 1,801 seconds. The authenticated state target ran a 10-second preflight against a 1,800-second budget. The timing preflight collected zero samples. Binary preflight results apply to the recorded fixtures only. The [claims](claims.json) and [applicability record](applicability.json) retain the full qualification criteria, including coverage, lifetime, concurrency and independent peer evidence. [Shared-core reuse](SHARED-CORE.md) depends on matching source, configuration and assumptions.

## Conclusion

The integrated Duplex code passed the measured rejection, state management and loopback checks. Tamarin verified **3/5** declarations. The model admits a completed exchange, links client authentication to the client key event before final acceptance and rules out duplicate client acceptance. The searches for server authentication and client key secrecy timed out. Both remain inconclusive. The separate full-model searches exhausted their budgets. The initial exchange result applies only through confirmation under the model assumptions.

The owner accepted the measured behavior with the caller obligations above. Broader coverage, timing evidence, communication with an independent peer and commercial qualification retain their separate requirements.

## Verify the retained evidence

At the published revision, verify the [checksums](SHA256SUMS) and compare the Git tree below with `10d3fd017016098ff52a4b9fa70e907131962296`. The [source record](source-identity.json) gives each file's length, Git blob and SHA-256 digest. These commands inspect existing data only.

```sh
(cd Assurance && sha256sum -c SHA256SUMS)
git rev-parse HEAD:Source/QSMD
```

The [catalogue](index.json) links the archived records. The [campaign register](campaign.json) links the frozen inputs and compiler settings to job receipts, artifact identifiers and retention records. QRCS retains the underlying archives independently of GitHub download availability.
