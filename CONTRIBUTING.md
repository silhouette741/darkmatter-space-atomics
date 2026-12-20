# Contributing to DarkMatter

Start with `darkmatter demo`, then inspect one run's `atomic.json`, `evidence/trace.json`, `manifest.json`, and `review.json`. Issues and pull requests should include the target build, expected behavior, exact reproduction command, raw evidence that can be shared, and the claim limit. Remove credentials and identifying mission data before posting.

For a new adapter, use `examples/adapter_template`. Keep its entry point, API version and capability declaration explicit. Add a conformance test that installs the plugin separately from DarkMatter, runs one supported atomic, reviews the output, and demonstrates a changed artifact failing review. Target-specific command and recovery logic belongs in the adapter. Do not fork the core for a mission dictionary.

For a new atomic, follow `ATOMICS.md`. Prefer a distinct trust boundary and measured outcome over renaming an existing test. Include a control and recovery. SPARTA IDs are candidate mappings until target-specific execution supports credit. Open a mapping correction if a case does not fit the pinned taxonomy.

Changes to the evidence format or adapter API need a version update and a reviewer that still handles preserved bundles. Run the package tests on Windows and Linux when the change affects both. No cloud account is needed to run tests or review evidence.
