# Atomic authoring

An atomic is a versioned test hypothesis, not a SPARTA coverage award. The packaged `atomics/demo_catalog_v1.json` lists the contained model cases. Each specifies an ID, a distinct case, a target capability, a name and category, an optional candidate SPARTA ID, and an optional handbook case reference. The candidate mapping is reviewed against the pinned `sparta_index_4_0_1.json` before it appears in the coverage ledger.

For a new target, write the hypothesis and the observable decision first. Declare the required command or telemetry capability, a matched control, the bounded probe, the observer, the recovery predicate, and the highest proof tier possible. Add target-specific actions inside an adapter. Keep the same semantic atomic ID only when the target implementation tests the same behavior and control. Preserve the target's exact bytes and decisions in its bundle.

`DM-SIM-001` is the worked example: the contained model and independent template fixture both submit a first no-op, an exact repeat and a new-sequence control. The cFS v2 adapter runs the same semantic replay on the pinned sample UDP applications. Their transports and evidence tiers differ. A FlatSat archived replay belongs to the older `DM-REPLAY-NOOP-1` contract.

The 31 packaged demo cases are deterministic exercises with deliberately weak probe policies. Their model execution must not be reported as a vulnerable spacecraft, cFS, F Prime, Yamcs, or RF system. `darkmatter coverage --campaign <demo-dir> --output coverage.json` creates a 270-row ledger that labels these as synthetic and leaves mission applicability unassessed. Three cases currently have no SPARTA candidate; retain that status until a justified mapping is reviewed.

When adding a case, run it and review its raw bundle, test a tampered copy, and test a normal control. Record whether the observer is in the same process, on the same host, or independent hardware. A result without target effect remains attempted or bounded at its observed stage.

Published bundles pin the exact catalog resource bytes. Treat a released catalog snapshot as immutable: put added contracts in a new snapshot and route only the new IDs to it. `cfs_catalog_v1.json` remains pinned by the earlier erroneous-input bundle; `cfs_catalog_v2.json` preserves the snapshot used by the selected telemetry run. Changing a prior snapshot makes its existing evidence fail review.

`DM-YAMCS-LINK-001` is a ground-system sample contract. It requires two actively flowing telemetry links before action. Its wrong-link 404 control and a rising primary counter show that an invalid request has no effect; the selected link then freezes while the second link keeps receiving, and the primary counter rises after recovery. REST counters and the server log share one Yamcs host, so the result establishes local ingress interruption and restoration, not an operator display or spacecraft effect.
