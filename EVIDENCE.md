# Reproducible example evidence

`examples/evidence/contained-mission-v1` is an actual 31-case local run of the packaged contained mission model. It is a synthetic proof tier and contributes no external-stack or hardware execution credit. Review it with:

```text
darkmatter review examples/evidence/contained-mission-v1
```

Campaign manifest SHA-256: `8093c21633bfd295ff7751a368a430b022c12017cf883cd3617bdb6baef10e2d`. This repository pin detects edits relative to this commit; it is not third-party custody.

## cFS sample-stack evidence

`cfs-replay-derivative`, `cfs-view-derivative`, `cfs-errin-derivative`, `cfs-selected-tm-derivative`, and `cfs-event-derivative` are separate runs of cFS 7.0.1 sample UDP applications inside a loopback-only Linux network namespace. They record repeated no-op processing, temporary diversion of sample telemetry with restoration, malformed sample command handling, selected subscription removal, and selected event-ID filtering. These are sample-stack observations, not spacecraft, RF, TC transfer-frame, or unauthorized command findings.

The public bundles are **redacted derivatives**. Local source/runtime paths, text-log build attribution, and capture output paths where present were replaced; packet captures, sent command bytes, telemetry records, and stage observations were retained. `cfs-derivatives.json` records original private and public manifest hashes. The originals remain in the local private lab archive. The public hashes cannot establish independent custody of those originals.

Review from any DarkMatter installation:

```text
darkmatter review examples/evidence/cfs-replay-derivative
darkmatter review examples/evidence/cfs-view-derivative
darkmatter review examples/evidence/cfs-errin-derivative
darkmatter review examples/evidence/cfs-selected-tm-derivative
darkmatter review examples/evidence/cfs-event-derivative
```

All five derivative bundles passed offline review after redaction. The view bundle's raw reviewer checks nine predeclared actions, continuous cFS event packet sequence across collectors, a malformed-input control, and two restoration observations. The erroneous-input bundle checks six fresh-process cases: valid input, a checksum-bit mutation, a wrong-length negative control, byte-identical replay, and recovery. Its input bytes come from the sender record; it has no independent ingress pcap. The selected telemetry bundle checks 11 commands against an ingress pcap, app events against a separately bound UDP collector, housekeeping continuity during the event gap, and restored events. The selected event-filter bundle checks 12 commands against its ingress pcap, a wrong-ID negative control, the event gap, the sample app command counter advancing to four, and event restoration with the counter reaching five.

## Yamcs sample ground-stack evidence

`yamcs-link-derivative` is a redacted derivative of a fresh Yamcs 5.14.3 simulation run on loopback TCP. Its reviewer checks a rising primary link count before action, a 404 and continued ingress after the wrong-link control, a frozen primary count during disable, continued ingress on the second link, and a rising primary count after enable. The original and derivative manifest hashes are in `ground-derivatives.json`. The observed recovery interval was 5.12 seconds from disable response to the restored observation. REST counters and the server log come from one Yamcs host, so this is not an independent downstream view or an authorization test.

```text
darkmatter review examples/evidence/yamcs-link-derivative
```

## F Prime reference flight-stack evidence

`fprime-event-derivative` is a redacted derivative of a fresh F Prime v4.4.0 Ref run on loopback TCP. Its reviewer checks 12 exact command submissions, a wrong-ID filter control, the selected no-op event missing only during the probe, four processed no-ops in the flight log, a continuing GDS event marker and command-dispatch telemetry, and event restoration after the filter is removed. `flight-derivatives.json` pins the private original and public derivative manifests. This is a sample reference-stack result; operator display, authorization, RF, and spacecraft effects were not measured.

```text
darkmatter review examples/evidence/fprime-event-derivative
```

`examples/event-view-cfs-fprime.json` compares the two reviewed `DM-EVENT-VIEW-001` runs. Both show the selected event visibility pattern `[1, 1, 0, 1]`. cFS processed five sample no-ops because its binary EVS filter needed a primer; F Prime processed four. The comparison preserves each architecture's evidence tier and does not add a new SPARTA mapping.
