# QSMD distribution and evidence

**Engineering review closed on 31 December 2026.** QSMP Duplex uses two peers that authenticate each other. QRCS recorded 6/6 passing regression groups, three verified packet assertions for a fixed handshake and six passing loopback groups. The checks covered rejection at sequence exhaustion, log preservation and authenticated traffic after a synchronized key change.

Tamarin verified **3/5** declarations. The model admits a completed exchange, links client authentication to the client key event before final acceptance and rules out duplicate client acceptance. The searches for server authentication and client key secrecy timed out. Both remain inconclusive. The [owner decisions](../Assurance/README.md#owner-decisions) apply to the caller's buffer obligations and one job launch. The supporting records retain the measured coverage shortfalls and the absence of timing samples.

QSMP Duplex is a public proof of concept under the [QRCS-PREL license](../License.txt). QRCS accepted the measured native scope on 27 December 2026. The [current assessment](../Assurance/README.md) records the repair, packet and endpoint results. The [initial exchange](../Assurance/README.md#initial-key-exchange) has a separate symbolic assessment.

## Earlier platform records

| Gate | Result | Evidence |
|---|---|---|
| Windows MSVC x64 in-memory | PASS. 13 distinct configurations, 16/16 CTest executions | [Windows summary](../Assurance/Components/Protocol/QSMP-06-CI-Qualification/Results/windows-msvc-x64.log) |
| Linux GCC scalar representative | PASS. 10/10 functional groups | [Linux log](../Assurance/Components/Protocol/QSMP-06-CI-Qualification/Results/linux-gcc-x64.log) |
| Historical Linux complete 12-profile matrix | Recorded 69/69 groups in a separate earlier source campaign | [Historical records](../Assurance/Components/Protocol/QSMP-Public-Profile-Parity/README.md) |

The platform records apply to their own revisions. See the [integration review](../Assurance/EngineeringReview.md) and the [qualification criteria](../Assurance/applicability.json) for the boundaries of full protocol qualification. SDK distribution has its own acceptance process.
