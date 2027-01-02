# QSMD repair qualification

The job checked the Duplex receiver, packet conversion, diagnostics and logging. It compared accepted and rejected inputs, checked that a full counter stayed unchanged and verified that invalid writes left the log length intact.

**6/6 regression groups passed.** The instrumented run recorded no address, undefined behavior or leak diagnostics. A separate bounded check verified three assertions for a fixed handshake. The [results](Results/README.md) show what each check established. The [loopback groups](../QSMP-Public/Results/endpoints.json) belong to a different job.

## Recorded inputs

[Job 160954653164](https://github.com/QRCS-CORP/QSMD/actions/runs/52055006802/job/160954653164) checked out [`41d7d2c757ccf03f6c6fa71e145f3450ff6b9417`](https://github.com/QRCS-CORP/QSMD/commit/41d7d2c757ccf03f6c6fa71e145f3450ff6b9417) using the [execution workflow](https://github.com/QRCS-CORP/QSMD/blob/e14c0c3b5f676a588267584c26ade58f26f740cc/.github/workflows/qsmp-pa02-repairs.yml). The [frozen manifest](../../../campaign.json) records the job definition under `execution_manifest`. The checkout and workflow revisions identify distinct inputs.

| Input | Recorded value |
|---|---|
| Runner | ubuntu-24.04 20261129.29.1 |
| Target | `x86_64-pc-linux-gnu` |
| Compiler | Ubuntu clang version 18.1.3 (1ubuntu1) |
| Dependency | [QSC 1a84e4d21b39](https://github.com/QRCS-CORP/QSC/tree/1a84e4d21b39bca680b08a7ce67c4ed185c7426b) |
| Fixture | [Auxiliary checks](https://github.com/QRCS-CORP/QSMD/blob/41d7d2c757ccf03f6c6fa71e145f3450ff6b9417/Tests/Assurance/auxiliary-security.c) with ASan, UBSan, LSan and LLVM coverage |
| Packet model | [CBMC harness](https://github.com/QRCS-CORP/QSMD/blob/41d7d2c757ccf03f6c6fa71e145f3450ff6b9417/Tests/Assurance/packet-bmc.c) with unwind bound 5 and unwinding assertions |

The [result ledger](Results/README.md) identifies each checked behavior. The [production source record](../../../source-identity.json) ties this execution to the integrated files. The fixture links preserve the versions used in the hosted job.
