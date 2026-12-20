# DarkMatter contained mission demo

Executed: 31 atomics; all evidence bundles reviewed.

Each case runs a control and probe from the same starting state, then records recovery.
Proof tier: synthetic mission model. The probe profiles intentionally contain weaknesses.

| Atomic | Behavior | SPARTA candidate | Outcome |
| --- | --- | --- | --- |
| DM-SIM-001 | Repeated command processing | EX-0001.01 | OBSERVED |
| DM-SIM-002 | Unkeyed error check mistaken for origin | DE-0004 | OBSERVED |
| DM-SIM-003 | Command role bypass | DE-0011 | OBSERVED |
| DM-SIM-004 | Critical-command clearance bypass | DE-0006 | OBSERVED |
| DM-SIM-005 | Partner delegation overreach | IA-0009 | OBSERVED |
| DM-SIM-006 | Crosslink authority propagation | LM-0003 | OBSERVED |
| DM-SIM-007 | Forged telemetry changes operator view | IMP-0010 | OBSERVED |
| DM-SIM-008 | Stale telemetry appears fresh | DE-0003 | OBSERVED |
| DM-SIM-009 | Downlink diversion causes loss of view | DE-0002 | OBSERVED |
| DM-SIM-010 | Alarm threshold manipulation | DE-0003 | OBSERVED |
| DM-SIM-011 | Command history omission | DE-0003 | OBSERVED |
| DM-SIM-012 | Audit event suppression | DE-0010 | OBSERVED |
| DM-SIM-013 | Command queue pressure and missed service | IMP-0013 | OBSERVED |
| DM-SIM-014 | Virtual clock shift changes scheduled action | IMP-0014 | OBSERVED |
| DM-SIM-015 | Unsigned update activation | IA-0001 | OBSERVED |
| DM-SIM-016 | File destination escapes bucket | unmapped | OBSERVED |
| DM-SIM-017 | Supervised command bypasses hold queue | DE-0006 | OBSERVED |
| DM-SIM-018 | Unauthorized command stream selection | DE-0011 | OBSERVED |
| DM-SIM-019 | Restricted command option override | DE-0011 | OBSERVED |
| DM-SIM-020 | Protected command accepted in safe mode | DE-0001 | OBSERVED |
| DM-SIM-021 | Verification attributed to wrong request | DE-0003 | OBSERVED |
| DM-SIM-022 | Telemetry calibration changes displayed value | IMP-0010 | OBSERVED |
| DM-SIM-023 | Sequence gap missed by ground consumer | DE-0003 | OBSERVED |
| DM-SIM-024 | Changed file accepted under stale digest | IA-0001 | OBSERVED |
| DM-SIM-025 | Signed firmware version rollback | EX-0004 | OBSERVED |
| DM-SIM-026 | Expired ground session still commands | PER-0005 | OBSERVED |
| DM-SIM-027 | Stored command content executes in view | unmapped | OBSERVED |
| DM-SIM-028 | Ground data sent to alternate sink | EXF-0004 | OBSERVED |
| DM-SIM-029 | Wrong SLE provider accepted | unmapped | OBSERVED |
| DM-SIM-030 | False navigation input changes payload decision | EX-0002 | OBSERVED |
| DM-SIM-031 | Fault leaves process unavailable | DE-0001 | OBSERVED |

Run `darkmatter review <this-directory>` to recheck every bundle and the campaign manifest.
The model demonstrates test mechanics; it does not establish a vulnerability in an external stack.
