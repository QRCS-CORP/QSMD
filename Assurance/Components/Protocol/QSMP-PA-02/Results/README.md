# QSMD baseline receipts

The first six jobs exercised and analyzed QSMP Duplex. The five later controls checked whether each tool could run on its assigned input. A successful setup does not settle a proof, demonstrate timing behavior or satisfy a coverage target.

| Control | Hosted job | Receipt | Observation |
|---|---|---|---|
| codeql | [160301344976](https://github.com/QRCS-CORP/QSMD/actions/runs/51850315646/job/160301344976) | [pass](codeql.json) | CodeQL recorded zero results in its analysis report. |
| sanitizers | [160301345207](https://github.com/QRCS-CORP/QSMD/actions/runs/51850315646/job/160301345207) | [pass](sanitizers.json) | Packet, legacy, synchronized and selected profile groups passed with instrumentation. The responder fixture also ran on profile 12. |
| coverage | [160301345362](https://github.com/QRCS-CORP/QSMD/actions/runs/51850315646/job/160301345362) | [job passed](coverage.json) | The baseline reached 51.26% of lines and 38.55% of branch outcomes. Both targets remained unmet. |
| race | [160301345376](https://github.com/QRCS-CORP/QSMD/actions/runs/51850315646/job/160301345376) | [pass](race.json) | ThreadSanitizer covered 4 synchronized groups. |
| static | [160301345439](https://github.com/QRCS-CORP/QSMD/actions/runs/51850315646/job/160301345439) | [job passed](static.json) | Clang reported 20 occurrences across five initializations. The values were overwritten before use. R36 tracks maintainability. |
| fuzz | [160301345492](https://github.com/QRCS-CORP/QSMD/actions/runs/51850315646/job/160301345492) | [pass](fuzz.json) | The parser processed 37,132,903 inputs in 1,801 seconds. |
| cbmc | `160887675912` | [setup passed](cbmc.json) | The bounded checker ran on its fixture. The separate repair job records the three named assertions. |
| binary | `160887676115` | [timeout](binary.json) | The original attempt timed out. The last row supplies the completed result. |
| fault-state | `160887676169` | [setup passed](fault-state.json) | Five fault groups ran. The authenticated state target used 10 of the planned 1,800 seconds. |
| timing | `160887676189` | [setup passed](timing.json) | The timing setup completed with zero empirical samples. |
| formal | `160887676229` | [setup passed](formal.json) | The tool read the model. The later exchange job supplies the individual proof results. |
| binary | [160947046165](https://github.com/QRCS-CORP/QSMD/actions/runs/52052633480/job/160947046165) | [setup passed](binary-retry.json) | The binary check completed for its selected fixtures only. |

GitHub no longer serves run `52034221947`. The five unlinked job IDs identify that run. QRCS verified the size, SHA-256 digest, report and environment record of each archived artifact against its receipt. The four completed controls retain their original scope. The separate [binary receipt](binary-retry.json) supersedes the timeout.

The [campaign register](../../../../campaign.json) maps jobs to properties and records archive digests. The [method](../README.md) describes the diagnostic review.


The [repair results](../../QSMP-PA-03/Results/README.md) cover the integrated changes. The [initial exchange assessment](../../../../README.md#initial-key-exchange) gives the model assumptions and individual verdicts.
