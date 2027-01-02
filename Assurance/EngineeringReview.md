# QSMD engineering review

QSMP Duplex uses two peers that authenticate each other. The integration review asked whether the repaired files in the distribution were the files exercised in the hosted job.

**All 15 production entries matched.** The [regression groups](Components/Protocol/QSMP-PA-03/Results/README.md) passed 6/6. At counter exhaustion the receiver returned a channel error without changing state. The logger refused invalid writes without growing the file. The [endpoint results](Components/Protocol/QSMP-Public/Results/endpoints.json) add six distinct passing groups, including authenticated traffic on both sides of a symmetric key update.

The [31 December decision](README.md#owner-decisions) closes the engineering review for these configurations. Earlier compilation and test runs below retain their own scope.

## Integration and test identity

[Integration commit](https://github.com/QRCS-CORP/QSMD/commit/f0637ef9009b4b342aa22b0792c4a98fb215b60b) applies the three reviewed production changes to [the previous baseline](https://github.com/QRCS-CORP/QSMD/commit/8abf2a3936682a06a9995b1801d239935106a994). The logger rejects invalid writes. The receive path preserves the exhausted sequence counter. The header documents the return status. Public declarations, the wire format and profile selection are unchanged.

The native and analytical workflows compare their protected inputs with `f0637ef9009b4b342aa22b0792c4a98fb215b60b`. The [source ledger](source-identity.json) shows that every production blob matches the [qualified candidate](https://github.com/QRCS-CORP/QSMD/commit/41d7d2c757ccf03f6c6fa71e145f3450ff6b9417). The [repair receipt](Components/Protocol/QSMP-PA-03/Results/repairs.json) identifies the fixtures used on that candidate. The integration retains the existing main-branch test harnesses and build configuration.

## Earlier native qualification

| Scope | Hosted result | Run |
|---|---|---|
| Linux GCC native scalar | 1/1 job passed | [51846934392](https://github.com/QRCS-CORP/QSMD/actions/runs/51846934392) |
| Windows MSVC x64, 12 profiles in four batches | 4/4 jobs passed | [51846934419](https://github.com/QRCS-CORP/QSMD/actions/runs/51846934419) |
| Native build on Linux, Windows and macOS | 3/3 jobs passed | [51846934568](https://github.com/QRCS-CORP/QSMD/actions/runs/51846934568) |
| Public residual assurance | 6/6 jobs passed | [51850315646](https://github.com/QRCS-CORP/QSMD/actions/runs/51850315646) |

At [the native revision](https://github.com/QRCS-CORP/QSMD/commit/473452cec0db467c5619ed6dd235a7bcaa55bd4d), Linux recorded 10 named groups and Windows recorded 16 in-memory CTest executions across twelve synchronized profiles and four legacy runs. The build matrix records compilation separately. The six residual jobs used the [PA-02 baseline](Components/Protocol/QSMP-PA-02/README.md). Windows network transport and cross-host behavior remain outside those in-memory results.

The [assurance decision](README.md) records applicable findings, coverage and remaining requirements.
