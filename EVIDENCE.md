# Reproducible example evidence

`examples/evidence/contained-mission-v1` is an actual 31-case local run of the packaged contained mission model. It is a synthetic proof tier and contributes no external-stack or hardware execution credit. Review it with:

```text
darkmatter review examples/evidence/contained-mission-v1
```

Campaign manifest SHA-256: `8093c21633bfd295ff7751a368a430b022c12017cf883cd3617bdb6baef10e2d`. This repository pin detects edits relative to this commit; it is not third-party custody.

## cFS sample-stack evidence

`cfs-replay-derivative` and `cfs-view-derivative` are separate runs of cFS 7.0.1 sample UDP applications inside a loopback-only Linux network namespace. The first records repeated no-op processing; the second records temporary diversion of sample telemetry to an alternate loopback collector and restoration. These are sample-stack observations, not spacecraft, RF, TC transfer-frame, or unauthorized command findings.

The public bundles are **redacted derivatives**. Local source/runtime paths, text-log build attribution, and capture output paths were replaced; exact packet captures, sent command bytes, telemetry records, and stage observations were retained. `cfs-derivatives.json` records original private and public manifest hashes. The originals remain in the local private lab archive. The public hashes cannot establish independent custody of those originals.

Review from an installation with `tshark` available:

```text
darkmatter review examples/evidence/cfs-replay-derivative
darkmatter review examples/evidence/cfs-view-derivative
```

Both derivative bundles passed the installed Linux reviewer after redaction. The view bundle's raw reviewer also checks nine predeclared actions, continuous cFS event packet sequence across collectors, a malformed-input control, and two restoration observations.
