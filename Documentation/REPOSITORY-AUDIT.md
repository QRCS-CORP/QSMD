# QSMD repository audit

The public QSMP Duplex repository contains the C protocol library, native tests and assurance records. The [engineering review](../Assurance/EngineeringReview.md) records integration of F06 and F08. The [assessment](../Assurance/README.md) carries the 27 December 2026 scoped engineering decision.

| Record | Interpretation |
|---|---|
| [Production inventory](../Assurance/source-identity.json) | 13 C and header files plus two project files at the integrated revision |
| [Native repair evidence](../Assurance/Components/Protocol/QSMP-PA-03/Results/README.md) | 6 groups and three bounded packet checks |
| [Wire correspondence](../Assurance/README.md#wire-correspondence) | Native flags and the scope of synchronized updates |
| [Evidence reuse](../Assurance/SHARED-CORE.md) | Shared protocol results transfer only with matching inputs and assumptions |

The build workflow records compilation. The native receipts identify executed groups. The original [modernization record](https://github.com/QRCS-CORP/QSMD/blob/ef9113b1bcb3972b636e6f3c4f116cdc9b1f94ce/Documentation/REPOSITORY-AUDIT.md) and [package manifest](../PACKAGE-MANIFEST.json) describe the earlier delivery. The [current catalogue](../Assurance/index.json) identifies the evidence for this assessment.
