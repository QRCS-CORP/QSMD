# QSMD baseline receipts

The ledger counts each control once. Each row links to its retained receipt. The completed binary job supplies the preflight result. The original timeout is preserved for traceability.

| Control | Hosted job | Evidence | Scope |
|---|---|---|---|
| codeql | [160301344976](https://github.com/QRCS-CORP/QSMD/actions/runs/51850315646/job/160301344976) | [pass](codeql.json) | Native baseline |
| sanitizers | [160301345207](https://github.com/QRCS-CORP/QSMD/actions/runs/51850315646/job/160301345207) | [pass](sanitizers.json) | Native baseline |
| coverage | [160301345362](https://github.com/QRCS-CORP/QSMD/actions/runs/51850315646/job/160301345362) | [pass](coverage.json) | Native baseline |
| race | [160301345376](https://github.com/QRCS-CORP/QSMD/actions/runs/51850315646/job/160301345376) | [pass](race.json) | Native baseline |
| static | [160301345439](https://github.com/QRCS-CORP/QSMD/actions/runs/51850315646/job/160301345439) | [pass](static.json) | Native baseline |
| fuzz | [160301345492](https://github.com/QRCS-CORP/QSMD/actions/runs/51850315646/job/160301345492) | [pass](fuzz.json) | Native baseline |
| cbmc | `160887675912` | [pass](cbmc.json) | Preflight |
| binary | `160887676115` | [timeout](binary.json) | Superseded attempt |
| fault-state | `160887676169` | [pass](fault-state.json) | Preflight |
| timing | `160887676189` | [pass](timing.json) | Preflight |
| formal | `160887676229` | [pass](formal.json) | Preflight |
| binary | [160947046165](https://github.com/QRCS-CORP/QSMD/actions/runs/52052633480/job/160947046165) | [pass](binary-retry.json) | Preflight |

GitHub no longer serves run `52034221947`. The five unlinked job IDs identify that run. QRCS verified the size, SHA-256 digest, report and environment record of each archived artifact against its receipt. The four completed controls retain their original scope. The separate [binary receipt](binary-retry.json) supersedes the timeout.

The [campaign register](../../../../campaign.json) maps jobs to properties and records archive digests. The [method](../README.md) describes the diagnostic review.
