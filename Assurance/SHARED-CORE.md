# QSMD source and evidence reuse

The qualified public core is `Source/QSMD` at [`f0637ef9009b`](https://github.com/QRCS-CORP/QSMD/commit/f0637ef9009b4b342aa22b0792c4a98fb215b60b). Its Git tree is `10d3fd017016098ff52a4b9fa70e907131962296`. The [source identity](source-identity.json) lists all 15 files, including build project metadata.

Reuse the [repair evidence](Components/Protocol/QSMP-PA-03/README.md) when the consuming edition has the same source tree, dependencies, compilation settings and relevant runtime assumptions. Preserve the original job identifiers. A matching tree does not establish the behavior of wrappers, ABI consumers, integration examples or packaging.

The [earlier comparison](Components/Protocol/QSMP-06-CI-Qualification/README.md) describes the revisions named in that receipt. The current identity record compares the public integration with the tested candidate.
