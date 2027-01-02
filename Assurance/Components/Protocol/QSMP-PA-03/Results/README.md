# QSMD repair results

All 6 groups passed in [one hosted job](https://github.com/QRCS-CORP/QSMD/actions/runs/52055006802/job/160954653164). The [receipt](repairs.json) includes the log digest, exact tool versions, coverage units and artifact metadata.

The fixture checked the following operations in the synchronized Duplex build. Each row represents one passing group.

| Operation | Observed behavior |
|---|---|
| Header fields | The fixture accepted the valid header and rejected the invalid field combinations it supplied. |
| Receive counter | At the maximum counter value, an otherwise valid header returned `qsmd_error_channel_down`. Receive state stayed unchanged. |
| Packet conversion | A packet made the round trip with exactly the required buffer sizes. The clearing check passed. The [caller](../../../../README.md#owner-decisions) still supplies the complete header, payload and writable space. |
| Diagnostic lookup | The fixture checked the lookup limits and obtained the expected responses at the tested boundaries. |
| Logging lifecycle | The fixture checked valid output, retention and disabled logging. |
| Invalid writes | The logger refused empty and oversized messages and left the length unchanged. |

## Fixed handshake model

CBMC checked a valid timestamp, acceptance of the corresponding handshake header and the resulting receive sequence update. It used an unwind bound of five with unwinding assertions. These checks describe one state transition. The [symbolic exchange](../../../../README.md#initial-key-exchange) has a separate model and verdict.

| Contract | CBMC assertion | Result |
|---|---|---|
| `BMC-TIME-VALID` | `main.assertion.1` | Pass |
| `BMC-KEX-HEADER-ACCEPT` | `main.assertion.2` | Pass |
| `BMC-KEX-RXSEQ-UPDATE` | `main.assertion.3` | Pass |

CBMC recorded 986 generated properties and zero failures, including the three assertions above in the total. The model fixes the handshake inputs and checks the specified state transition.

## Evidence integrity

QRCS verified 13 member checksums for [artifact 17954152555](https://github.com/QRCS-CORP/QSMD/actions/runs/52055006802/artifacts/17954152555). The archive digest is `sha256:ac9837be5b692da555052b3b5da47f48605f6ddeab1d1f61077f94e1e3bfab12`. The [execution inputs](../README.md) and [campaign register](../../../../campaign.json) preserve the mapping to the source and retained evidence.
