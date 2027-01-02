# QSMP Duplex profile qualification with QSC(8)

At stage 04D, the QSMDE candidate used twelve combinations of key encapsulation and signature algorithms. Each peer checks the other against a trusted verification key. Both peers contribute to the session keys.

The Linux x86-64 GCC suite checked the in-memory exchange, public credential encoding, private credential storage with boundary markers and authenticated traffic across four successive sets of traffic keys. The initiator requested two asymmetric updates and the responder requested a symmetric update. An extra run on each of profiles 1, 6 and 12 added a responder request for an asymmetric update. The fixture allowed an end of stream after both completion flags, so clean shutdown remains outside the result.

**48/48 profile groups and 15/15 additional groups passed.** The [run records](Results/) and [joint engineering notes](Provenance/README.md) identify the selected configurations. The protocol and fixtures ran with sanitizer checks. The QSC(8) static library was outside that instrumentation.

The results apply to the archived candidate. The [assessment](../../../README.md) identifies which later results apply to the integrated source. This archive establishes neither cross-platform equivalence nor SDK release readiness.
