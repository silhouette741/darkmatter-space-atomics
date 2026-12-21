# DarkMatter developer preview

DarkMatter is a local spacecraft and ground security test runner. It executes bounded atomics, keeps raw evidence and proof tiers, and can be extended with target adapters. The default campaign runs without hardware, accounts, Docker, cloud services, or an LLM.

## First run

Install from a source checkout with Python 3.12 or newer, then run:

```text
python -m pip install .
darkmatter demo
darkmatter review <output-path-printed-by-demo>
```

An offline wheel is also available in the release assets: `python -m pip install darkmatter_space_atomics-0.2.0a11-py3-none-any.whl`. The repository includes a hashed example campaign under `examples/evidence/contained-mission-v1`; see `EVIDENCE.md`.

`demo` runs 31 distinct cases against a packaged contained mission model in a few seconds. Its report is `report.md`; `campaign.json` and one hashed, individually reviewable bundle per atomic are in the same directory. To select a subset, use `darkmatter campaign --category telemetry` or `--atomic DM-SIM-001`. `darkmatter list` displays IDs and candidate SPARTA mappings.

The model's probe configurations deliberately contain weaknesses. These are **synthetic model observations** and give no cFS, F Prime, Yamcs, FlatSat, or operational spacecraft credit. The model tests command handling, telemetry integrity, ground history, link association, file and update policy, time, navigation, availability, and recovery. Each case saves a control and a probe from the same initial state plus restoration evidence. A reviewer replays the deterministic model and checks trace continuity and artifact hashes.

`darkmatter coverage --campaign <demo-dir> --output coverage.json` creates a pinned, 270-row SPARTA ledger. It records candidate mappings and executed proof tiers without assigning mission applicability. The SPARTA data and its separate license are described in `darkmatter/SPARTA-NOTICE.md`. For test design and contribution rules see `ATOMICS.md` and `CONTRIBUTING.md` in the source release.

## Connect a target

Install or write a package that registers a `darkmatter.adapters` entry point. The separate `examples/adapter_template` package in the source release implements `DM-SIM-001` on an independent local fixture. Try it without changing DarkMatter's core:

```text
python -m pip install ./examples/adapter_template
darkmatter target init --adapter template-fixture --target-id my-fixture --build-id v1 --output fixture.json
darkmatter target check fixture.json
darkmatter target list fixture.json
darkmatter run --profile fixture.json --atomic DM-SIM-001 --output fixture-run
darkmatter review fixture-run
```

For a real setup, replace the template's fixture command and observer code with local interfaces to your simulator or engineering model. Keep target credentials and command authority inside that environment. The profile format records adapter API version, target and build IDs, declared capabilities, configuration, and observer. `target check` confirms that the installed plugin declares the requested capabilities.

An API v1 adapter exposes `api_version`, `adapter_id`, `environment`, `active_target`, `capabilities`, `run(RunContext)`, and `review(RunContext, result)`. `run` writes raw evidence below its new output directory. `review` must recompute decisive facts from those files; a result flag alone does not count. The core pins the atomic and adapter source, hashes every artifact, and saves the exact target profile in the bundle. Consult `examples/adapter_template` for a complete installable example.

## Other evidence tiers

`DM-REPLAY-NOOP-1` is the earlier replay contract. `flatsat-archive` independently checks a preserved owned-board RF run; it makes no new contact. `cfs-sample` runs a fresh cFS 7.0.1 `ci_lab`/`to_lab` sample over isolated loopback UDP and needs Linux, `git`, and `dumpcap`. The selected telemetry capture also uses `tshark` when running a new trial. Saved pcapng evidence reviews use the packaged reader and need no external packet tool. Both replay contracts test a bounded no-op path. The cFS sample is not a TC transfer frame, SDLS, RF link, or flight-qualified mission stack.

`cfs-sample-v2` exposes that same sample replay under the new `DM-SIM-001` semantic contract. `cfs-view-v2` runs `DM-SIM-009` on the pinned cFS sample, temporarily routes telemetry to an alternate loopback collector, and observes restoration at the original collector. `cfs-errin-v1` runs `DM-CFS-ERRIN-001`: a valid no-op, checksum-bit-flipped no-op, wrong-length negative control, exact replay, and fresh-process recovery. `cfs-selected-tm-v1` runs `DM-CFS-TMSUP-001`: it removes a selected event telemetry subscription, checks that app processing and housekeeping continue, and requires two events after restoration. `cfs-event-v1` runs the same `DM-EVENT-VIEW-001` contract as the F Prime adapter: a wrong-ID filter leaves the no-op event visible, then filtering the selected ID hides one event while the sample command counter advances; removing the filter restores it. Five distinct cFS sample atomics have fresh contained runs; 29 demo cases remain model-only. These sample commands did not test authorization.

```text
darkmatter run --adapter flatsat-archive --workspace <producer-workspace> --output <new-dir>
darkmatter pin-cfs --source-dir <cfs-source> --runtime-dir <cfs-runtime> --output target.json
darkmatter run --adapter cfs-sample --target target.json --output <new-dir>
darkmatter run --adapter cfs-view-v2 --atomic DM-SIM-009 --target target.json --output <new-dir>
darkmatter run --adapter cfs-errin-v1 --atomic DM-CFS-ERRIN-001 --target target.json --output <new-dir>
darkmatter run --adapter cfs-selected-tm-v1 --atomic DM-CFS-TMSUP-001 --target target.json --output <new-dir>
darkmatter run --adapter cfs-event-v1 --atomic DM-EVENT-VIEW-001 --target target.json --output <new-dir>
darkmatter compare <reviewed-run-1> <reviewed-run-2> --output comparison.json
```

The cFS run must be launched inside a loopback-only network namespace. The archived FlatSat runner needs its original producer workspace; anyone can review an extracted evidence ZIP offline. `compare` accepts two reviewed targets under one atomic, or two distinct builds of the same target under that atomic. It reports observed result fields and adds no SPARTA credit.

## Yamcs ground-system sample

`yamcs-link-v1` runs `DM-YAMCS-LINK-001` on the clean Yamcs 5.14.3 `examples/simulation` TCP stack. It waits for flowing telemetry, verifies that a nonexistent-link action changes nothing, disables one TM link for two seconds while a second TM link continues, and checks inbound count recovery after re-enabling it. The stock example has authentication disabled; this atomic exercises local link visibility and recovery, not privilege enforcement. The published `yamcs-link-derivative` is a redacted evidence bundle, not a spacecraft result.

Build the pinned Yamcs example with JDK 17+ and Maven (`mvn -pl examples/simulation -am -DskipTests install`). Then, inside a loopback-only Linux network namespace with the Yamcs build available locally:

```text
darkmatter pin-yamcs --source-dir <clean-yamcs-5.14.3> --output yamcs-target.json
darkmatter run --adapter yamcs-link-v1 --atomic DM-YAMCS-LINK-001 --target yamcs-target.json --output <new-dir>
darkmatter review <new-dir>
```

The run uses Maven offline after the build and creates a disposable data directory. Its process, API traffic and simulator TCP links stay inside the namespace. Review of the saved bundle needs no Yamcs, Maven or network access.

## F Prime reference flight stack

`fprime-event-v1` runs `DM-EVENT-VIEW-001` on the unmodified F Prime v4.4.0 `Ref` deployment. It first proves a no-op event is visible, filters an unrelated ID as a negative control, then filters the no-op event ID. The GDS event stream omits only that selected event while the Ref flight log records all four no-ops, command-dispatch telemetry advances, and a distinct event marker remains visible. Removing the filter restores the selected event. This demonstrates a bounded sample event-visibility gap; it does not test command authorization, an operator display, RF, or spacecraft behavior.

The upstream source pin is `1a83bb878be673f405d5de3c0cc5ed37b5fc3596` (`v4.4.0`). Install Rust/Cargo 1.87 or newer, Python 3.12+, a C++ compiler, and CMake. In a clean clone of that tag:

```text
python3.12 -m venv <fprime-venv>
<fprime-venv>/bin/pip install -r requirements.txt
cd TestDeploymentsProject/Ref
<fprime-venv>/bin/fprime-util generate -f -DCARGO=/usr/bin/cargo
<fprime-venv>/bin/fprime-util build -j4
darkmatter pin-fprime --source-dir <clean-fprime-v4.4.0> --venv-dir <fprime-venv> --output fprime-target.json
darkmatter run --adapter fprime-event-v1 --atomic DM-EVENT-VIEW-001 --target fprime-target.json --output <new-dir>
darkmatter review <new-dir>
```

Run the active trial inside a loopback-only Linux network namespace. The published `fprime-event-derivative` is redacted; offline review needs no F Prime build, GDS, or network access.

The published `cfs-event-derivative` and `fprime-event-derivative` share one semantic contract. `examples/event-view-cfs-fprime.json` compares their reviewed results: both show visible, visible, suppressed, restored selected events, while the processing counts and witnesses remain target-specific. Reproduce the comparison offline with `darkmatter compare examples/evidence/cfs-event-derivative examples/evidence/fprime-event-derivative --output <new-json>`.

## Evidence limits

Each bundle has `atomic.json`, `invocation.json`, `result.json`, a hash manifest, a check-by-check review, and target-specific raw records. `darkmatter review` leaves the bundle unchanged and exits nonzero when verification fails. Hashes detect later edits but do not establish third-party custody or prove a witness was independent. The demo reviewer uses the same packaged model implementation; that is a consistency check on synthetic behavior. An external adapter must supply its own target and observer evidence. No LLM is needed for execution or review.
