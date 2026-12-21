# DarkMatter developer preview

Version 0.2.0a11 runs the same `DM-EVENT-VIEW-001` contract on a second flight architecture, the pinned cFS 7.0.1 sample stack. Its wrong-ID filter control leaves the selected event visible; the selected filter hides one no-op event while the sample housekeeping counter advances; removing it restores the event. An independent ingress PCAP records all 12 command submissions. The redacted derivative passes read-only review and a resealed forged downlink fails raw review. A published cross-stack comparison shows the common visibility pattern and separate cFS/F Prime proof tiers. No authorization, operator display, RF, or spacecraft effect is claimed.

Version 0.2.0a10 adds the first F Prime flight-stack adapter. `DM-EVENT-VIEW-001` ran fresh on an unmodified, pinned F Prime v4.4.0 Ref build in a loopback-only namespace. A wrong-ID filter left the selected event visible; filtering that event hid it from GDS while the flight log and dispatch telemetry showed continued command processing; removing the filter restored visibility. A redacted derivative passes offline review. This is a reference deployment result, with no operator display, RF, or spacecraft effect claim.

Version 0.2.0a9 adds the first ground-stack adapter. `DM-YAMCS-LINK-001` ran fresh on a clean, pinned Yamcs 5.14.3 simulation build in a loopback-only namespace. A matched wrong-link control was rejected; the primary TM count froze during a bounded disable while a second link continued; ingress resumed after enable. A reviewable redacted derivative is published. This does not test authentication, command authority, operator display freshness, or spacecraft behavior.

Version 0.2.0a8 adds a fourth fresh cFS sample-stack atomic, `DM-CFS-TMSUP-001`, with a candidate SPARTA `DE-0002.03` mapping. A bounded 11-command trial shows one selected event absent from the UDP telemetry collector while the app log records processing and a housekeeping packet remains visible. A malformed command control leaves the stream unchanged, two events confirm restoration, and an ingress pcap independently records submitted bytes. Saved pcapng review now uses a small strict packaged reader, so replay and telemetry bundle review works without an external `tshark` version. The public bundle is a labeled redacted derivative; no operator or spacecraft effect is claimed.

Version 0.2.0a7 adds a third fresh cFS sample-stack atomic, `DM-CFS-ERRIN-001`, with a candidate SPARTA `EX-0013.02` mapping. Six fresh-process cases compare valid input, a checksum-bit mutation, a wrong-length negative control, replay, and recovery. The result is a bounded sample UDP observation, not an operational or CVE claim. A labeled redacted derivative is published for offline review.

Version 0.2.0a6 makes offline review read-only and returns a failing process exit code for a failed verification. This fixes cross-platform review of Windows-created evidence and makes CI fail on an invalid bundle.

Version 0.2.0a5 derives target profile capabilities from the installed adapter and accepts reviewed same-target, distinct-build comparisons. The example adapter workflow is exercised in the Windows and Linux CI matrix.

This release adds a no-configuration `darkmatter demo` campaign with 31 contained-model atomics and offline review of every case. It adds target profiles, an API v1 adapter contract, a separately installable template fixture, a pinned 270-row SPARTA reference ledger, and fresh cFS sample replay and telemetry-route trials under the new atomic IDs.

Evidence tiers remain separate. The 31 model cases are synthetic; their probe profiles intentionally contain weaknesses. The template is an in-process fixture. The cFS trial is a sample UDP stack. The preserved FlatSat replay is an archived owned-board result. The release makes no mission, fleet, SDLS, or certification claim.

The hardware retune lease must be reconciled before new FlatSat contact.
