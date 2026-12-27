# QSMD repair results

All 6 groups passed in [one hosted job](https://github.com/QRCS-CORP/QSMD/actions/runs/52055006802/job/160954653164). The [receipt](repairs.json) includes the log digest, exact tool versions, coverage units and artifact metadata.

- Header acceptance and negative field paths
- Exhausted header receive counter
- Raw stream exact-extent and zeroization
- Diagnostic lookup bounds
- Logger lifecycle, retained output and disable
- Invalid logger write status and file preservation

## Fixed handshake model

| Contract | CBMC assertion | Result |
|---|---|---|
| `BMC-TIME-VALID` | `main.assertion.1` | Pass |
| `BMC-KEX-HEADER-ACCEPT` | `main.assertion.2` | Pass |
| `BMC-KEX-RXSEQ-UPDATE` | `main.assertion.3` | Pass |

CBMC recorded 986 generated properties and zero failures, including the three assertions above in the total. The model fixes the handshake inputs and checks the specified state transition.

## Evidence integrity

QRCS verified 13 member checksums for [artifact 17954152555](https://github.com/QRCS-CORP/QSMD/actions/runs/52055006802/artifacts/17954152555). The archive digest is `sha256:ac9837be5b692da555052b3b5da47f48605f6ddeab1d1f61077f94e1e3bfab12`. The [execution inputs](../README.md) and [campaign register](../../../../campaign.json) preserve the mapping to the source and retained evidence.
