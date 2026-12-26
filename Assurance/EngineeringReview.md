# QSMD engineering review

Review date: 2026-12-25. Inspected source revision: `f2bfb1b519bd6e35750710903b452028c103f070`.

## Integrated native qualification

| Scope | Hosted result | Run |
|---|---|---|
| Linux GCC native scalar | 1/1 job passed | [51846934392](https://github.com/QRCS-CORP/QSMD/actions/runs/51846934392) |
| Windows MSVC x64, 12 profiles in four batches | 4/4 jobs passed | [51846934419](https://github.com/QRCS-CORP/QSMD/actions/runs/51846934419) |
| Native build on Linux, Windows and macOS | 3/3 jobs passed | [51846934568](https://github.com/QRCS-CORP/QSMD/actions/runs/51846934568) |
| Public residual assurance | 6/6 jobs passed | [51850315646](https://github.com/QRCS-CORP/QSMD/actions/runs/51850315646) |

The native Linux and Windows qualification workflows pin QSC to `1a84e4d21b39bca680b08a7ce67c4ed185c7426b`. Windows CTest covers in-memory native KEX, credentials and invalid input; it is not a live Windows network campaign.

The earlier Build and native qualification revision is `473452cec0db467c5619ed6dd235a7bcaa55bd4d`. Subsequent differences are limited to supplemental assurance workflow/harness files; the native core, common test harness and build configuration remain unchanged. The latest residual run is at the inspected revision and records successful CodeQL, sanitizers, race, coverage, fuzz and static jobs. The separate protocol assurance campaign evaluates detailed findings and acceptance.

## Source and distribution review

The shared native implementation has 13 C/header files and ten common test/build files. The native public source is the reconciled reference for the two private client files; the private cleanup restores byte identity. Public-specific assurance tests remain in the public repository.

Public distribution remains research/evaluation source. No new private product code or license is published. The PACKAGE-MANIFEST.json describes the earlier staged changed-file package; it is not a current release inventory. A future release inventory must exclude removed demonstration projects.

## Disposition

Integrated native qualification evidence accepted within its recorded scope. This review reconciles current source and documentation, not a completed commercial SDK release. Detailed residual findings are tracked in the protocol assurance campaign.
