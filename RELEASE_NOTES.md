# DarkMatter developer preview

Version 0.2.0a6 makes offline review read-only and returns a failing process exit code for a failed verification. This fixes cross-platform review of Windows-created evidence and makes CI fail on an invalid bundle.

Version 0.2.0a5 derives target profile capabilities from the installed adapter and accepts reviewed same-target, distinct-build comparisons. The example adapter workflow is exercised in the Windows and Linux CI matrix.

This release adds a no-configuration `darkmatter demo` campaign with 31 contained-model atomics and offline review of every case. It adds target profiles, an API v1 adapter contract, a separately installable template fixture, a pinned 270-row SPARTA reference ledger, and fresh cFS sample replay and telemetry-route trials under the new atomic IDs.

Evidence tiers remain separate. The 31 model cases are synthetic; their probe profiles intentionally contain weaknesses. The template is an in-process fixture. The cFS trial is a sample UDP stack. The preserved FlatSat replay is an archived owned-board result. The release makes no mission, fleet, SDLS, or certification claim.

The hardware retune lease must be reconciled before new FlatSat contact.
