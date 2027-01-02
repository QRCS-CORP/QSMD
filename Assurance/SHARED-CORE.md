# QSMD source and evidence reuse

A product that embeds QSMP Duplex can cite the native tests when its copies of the measured files and their operating conditions match. Each peer checks the other against a trusted verification key. Both peers contribute to the session keys.

For example, the [repair job](Components/Protocol/QSMP-PA-03/Results/README.md) exercised receipt of a valid header with an exhausted counter. The receiver preserved its state. All 6 groups passed. A wrapper that supplies a buffer must still meet the [calling contract](README.md#owner-decisions). Matching C files cannot show how a wrapper sizes that buffer.

## Comparison procedure

Compare every path and blob with the source record below. Check the QSC revision, selected profile, synchronization mode, compiler settings and execution environment before citing the original job. Count each result once.

The qualified public core is `Source/QSMD` at [`f0637ef9009b`](https://github.com/QRCS-CORP/QSMD/commit/f0637ef9009b4b342aa22b0792c4a98fb215b60b). Its Git tree is `10d3fd017016098ff52a4b9fa70e907131962296`. The [source identity](source-identity.json) lists all 15 files, including build project metadata.

Reuse the [repair evidence](Components/Protocol/QSMP-PA-03/README.md) when the consuming edition has the same source tree, dependencies, compilation settings and relevant runtime assumptions. Preserve the original job identifiers. A matching tree does not establish the behavior of wrappers, ABI consumers, integration examples or packaging.

The [earlier comparison](Components/Protocol/QSMP-06-CI-Qualification/README.md) describes the revisions named in that receipt. The current identity record compares the public integration with the tested candidate.
