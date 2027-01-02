# QSMD baseline and tool integration

The Duplex baseline examined packet handling, the synchronized exchange and selected profiles before the integrated repairs. The native tests exercised the code under memory and race instrumentation. The parser received generated inputs. The analysis jobs inspected source and measured which paths the tests reached.

**The six jobs completed successfully.** The baseline reached 51.26% of lines and 38.55% of branch outcomes. Those measurements fell below the project targets. The timing control collected zero samples, so it supports no timing conclusion. See the [accepted scope](../../../README.md#qualification-boundaries) for the limits on these results.

## Execution records

[Six native jobs](https://github.com/QRCS-CORP/QSMD/actions/runs/51850315646) passed at [`f2bfb1b519bd`](https://github.com/QRCS-CORP/QSMD/commit/f2bfb1b519bd6e35750710903b452028c103f070). The runner recorded sanitizer, race, parser fuzzing, coverage, CodeQL and Clang analysis results. The parser completed 37,132,903 executions in 1,801 seconds.

CodeQL recorded zero SARIF results. Clang reported 20 occurrences across 5 initializations. The assigned values were overwritten before use. QRCS retained R36 for maintainability review.

ThreadSanitizer covered 4 synchronized groups. The five analytical controls established tool integration. Five fault groups and a ten-second stateful fuzz budget provided an initial execution check. The [result ledger](Results/README.md) separates each control from the [repair evidence](../QSMP-PA-03/README.md). Build, parsing and fixture outcomes carry no additional protocol proof or timing claim.
