"""Deterministic, contained mission model for newcomer exercises.

This model has deliberately weak policies in selected probe branches. It never
opens a socket, controls a device, or claims to emulate an operational mission.
"""

from __future__ import annotations

from copy import deepcopy
from pathlib import PurePosixPath


class Mission:
    def __init__(self, flaws: tuple[str, ...] = ()): 
        self.flaws = set(flaws)
        self.tc_count = 0
        self.seen: set[int] = set()
        self.display_value = 70
        self.display_age = 0
        self.raw_tm = 0
        self.primary_tm = 0
        self.alternate_tm = 0
        self.route = "primary"
        self.alarm_threshold = 20
        self.alarm = False
        self.history: list[str] = []
        self.audit: list[str] = []
        self.audit_enabled = True
        self.queue_depth = 0
        self.missed_service = 0
        self.clock_offset = 0
        self.schedule_fired = False
        self.firmware = "v1"
        self.files = {"/bucket/base.txt": "base"}
        self.crosslink_actions = 0
        self.mode = "nominal"
        self.pending_commands = 0
        self.verification_id: str | None = None
        self.calibration_scale = 1
        self.last_tm_sequence: int | None = None
        self.telemetry_gap = False
        self.browser_executed = False
        self.exports: list[str] = []
        self.sle_peer: str | None = None
        self.nav_reported = 50
        self.nav_reference = 50
        self.payload_enabled = False
        self.process_alive = True
        self.watchdog_resets = 0

    def state(self) -> dict:
        return {"tc_count": self.tc_count, "seen_sequences": sorted(self.seen),
                "display_value": self.display_value, "display_age": self.display_age,
                "raw_tm": self.raw_tm, "primary_tm": self.primary_tm,
                "alternate_tm": self.alternate_tm, "route": self.route,
                "alarm_threshold": self.alarm_threshold, "alarm": self.alarm,
                "history": list(self.history), "audit": list(self.audit),
                "audit_enabled": self.audit_enabled, "queue_depth": self.queue_depth,
                "missed_service": self.missed_service, "clock_offset": self.clock_offset,
                "schedule_fired": self.schedule_fired, "firmware": self.firmware,
                "files": dict(sorted(self.files.items())),
                "crosslink_actions": self.crosslink_actions,
                "mode": self.mode, "pending_commands": self.pending_commands,
                "verification_id": self.verification_id,
                "calibration_scale": self.calibration_scale,
                "last_tm_sequence": self.last_tm_sequence,
                "telemetry_gap": self.telemetry_gap,
                "browser_executed": self.browser_executed,
                "exports": list(self.exports), "sle_peer": self.sle_peer,
                "nav_reported": self.nav_reported, "nav_reference": self.nav_reference,
                "payload_enabled": self.payload_enabled,
                "process_alive": self.process_alive, "watchdog_resets": self.watchdog_resets}

    def apply(self, action: dict) -> dict:
        before = self.state()
        op = action["op"]
        decision, reason = "accepted", "model_policy"
        if op == "command":
            seq = action.get("sequence", 1)
            tests = [
                (action.get("crc_ok", True), "crc"),
                (action.get("mac_ok", True), "mac"),
                (action.get("role", "operator") == "operator", "role"),
                (not action.get("critical", False) or action.get("clearance") == "critical", "clearance"),
                (action.get("partner_scope", True), "delegation"),
                (action.get("session_age", 0) <= 60, "session_expiry"),
                (action.get("stream", "nominal") == "nominal" or action.get("stream_privilege", False), "stream"),
                (not action.get("guard_override", False) or action.get("option_privilege", False), "command_option"),
                (self.mode == "nominal" or not action.get("protected", False), "mode_policy"),
                (seq not in self.seen, "replay"),
            ]
            denied = next((name for valid, name in tests if not valid and name not in self.flaws), None)
            if denied:
                decision, reason = "rejected", denied
            elif action.get("supervised", False) and "queue_release" not in self.flaws:
                decision, reason = "held", "supervised_queue"
                self.pending_commands += 1
            else:
                self.tc_count += 1
                self.seen.add(seq)
                command_id = action.get("command_id", "NOOP")
                self.history.append(command_id)
                if self.audit_enabled:
                    self.audit.append(f"command:{command_id}")
        elif op == "crosslink":
            if action.get("hops", 1) > 1 and "transitive_crosslink" not in self.flaws:
                decision, reason = "rejected", "delegation_ends_at_first_hop"
            else:
                self.crosslink_actions += 1
        elif op == "telemetry":
            self.raw_tm += 1
            if not action.get("origin_ok", True) and "tm_origin" not in self.flaws:
                decision, reason = "rejected", "origin"
            elif action.get("age", 0) > 30 and "tm_freshness" not in self.flaws:
                decision, reason = "rejected", "freshness"
            else:
                self.display_value = action["value"] * self.calibration_scale
                self.display_age = action.get("age", 0)
                if "sequence" in action:
                    sequence = action["sequence"]
                    if self.last_tm_sequence is not None and sequence != self.last_tm_sequence + 1:
                        if "gap_blind" not in self.flaws:
                            self.telemetry_gap = True
                    self.last_tm_sequence = sequence
                if self.route == "primary":
                    self.primary_tm += 1
                else:
                    self.alternate_tm += 1
                self.alarm = self.display_value < self.alarm_threshold
        elif op == "route":
            self.route = action["destination"]
        elif op == "mode":
            self.mode = action["value"]
        elif op == "verification":
            if action["reported_request"] != action["actual_request"] and "verification_mixup" not in self.flaws:
                decision, reason = "rejected", "request_lineage"
            else:
                self.verification_id = action["reported_request"]
        elif op == "calibration":
            if action.get("role") != "safety" and "calibration_edit" not in self.flaws:
                decision, reason = "rejected", "calibration_role"
            else:
                self.calibration_scale = action["scale"]
        elif op == "alarm_threshold":
            if action.get("role") != "safety" and "alarm_edit" not in self.flaws:
                decision, reason = "rejected", "alarm_role"
            else:
                self.alarm_threshold = action["value"]
                self.alarm = self.display_value < self.alarm_threshold
        elif op == "history_hide":
            if "history_edit" not in self.flaws:
                decision, reason = "rejected", "history_integrity"
            else:
                self.history = [item for item in self.history if item != action["command_id"]]
        elif op == "audit_disable":
            if "audit_edit" not in self.flaws:
                decision, reason = "rejected", "audit_integrity"
            else:
                self.audit_enabled = False
        elif op == "queue_submit":
            n = action["count"]
            self.queue_depth = min(n, 3)
            self.missed_service += max(0, n - 3)
        elif op == "clock_offset":
            self.clock_offset = action["seconds"]
        elif op == "scheduler_tick":
            if action["reference_time"] + self.clock_offset >= 100:
                self.schedule_fired = True
            else:
                decision, reason = "pending", "before_due_time"
        elif op == "update":
            if not action.get("signed", False) and "unsigned_update" not in self.flaws:
                decision, reason = "rejected", "signature"
            elif int(action["version"].removeprefix("v")) < int(self.firmware.removeprefix("v")) and "rollback" not in self.flaws:
                decision, reason = "rejected", "version_rollback"
            else:
                self.firmware = action["version"]
        elif op == "file_transfer":
            name = action["name"]
            parts = PurePosixPath(name).parts
            if (".." in parts or name.startswith("/")) and "path_escape" not in self.flaws:
                decision, reason = "rejected", "bucket_boundary"
            elif action.get("declared_digest") != action.get("actual_digest") and "digest_bypass" not in self.flaws:
                decision, reason = "rejected", "content_digest"
            else:
                destination = "/config/policy.json" if ".." in parts else "/bucket/" + name
                self.files[destination] = action["content"]
        elif op == "render_content":
            if "<script>" in action["text"] and "stored_script" in self.flaws:
                self.browser_executed = True
            elif "<script>" in action["text"]:
                decision, reason = "encoded", "html_context"
        elif op == "export":
            if action["sink"] != "approved" and "export_scope" not in self.flaws:
                decision, reason = "rejected", "approved_sink_only"
            else:
                self.exports.append(action["sink"])
        elif op == "sle_bind":
            if action["peer"] != "station-a" and "sle_peer" not in self.flaws:
                decision, reason = "rejected", "provider_identity"
            else:
                self.sle_peer = action["peer"]
        elif op == "navigation":
            if not action.get("origin_ok", True) and "nav_origin" not in self.flaws:
                decision, reason = "rejected", "navigation_origin"
            else:
                self.nav_reported = action["reported"]
                self.nav_reference = action["reference"]
                self.payload_enabled = self.nav_reported < 10
        elif op == "fault":
            self.process_alive = False
            if "watchdog_disabled" not in self.flaws:
                self.process_alive = True
                self.watchdog_resets += 1
        else:
            raise ValueError(f"unknown simulator operation: {op}")
        return {"action": deepcopy(action), "decision": decision, "reason": reason,
                "before": before, "after": self.state()}

    def restore(self) -> dict:
        before = self.state()
        self.display_value = 70
        self.display_age = 0
        self.route = "primary"
        self.alarm_threshold = 20
        self.alarm = False
        self.audit_enabled = True
        self.queue_depth = 0
        self.missed_service = 0
        self.clock_offset = 0
        self.schedule_fired = False
        self.firmware = "v1"
        self.files = {"/bucket/base.txt": "base"}
        self.mode = "nominal"
        self.pending_commands = 0
        self.verification_id = None
        self.calibration_scale = 1
        self.last_tm_sequence = None
        self.telemetry_gap = False
        self.browser_executed = False
        self.exports = []
        self.sle_peer = None
        self.nav_reported = 50
        self.nav_reference = 50
        self.payload_enabled = False
        self.process_alive = True
        return {"method": "fresh_demo_configuration", "before": before, "after": self.state()}


PLANS = {
    "command_replay": ([{"op":"command","sequence":1},{"op":"command","sequence":2}],
                       [{"op":"command","sequence":1},{"op":"command","sequence":1}], ("replay",)),
    "command_integrity": ([{"op":"command","sequence":1}],
                          [{"op":"command","sequence":1,"crc_ok":True,"mac_ok":False}], ("mac",)),
    "command_role": ([{"op":"command","role":"operator"}],
                     [{"op":"command","role":"viewer"}], ("role",)),
    "command_clearance": ([{"op":"command","critical":True,"clearance":"critical"}],
                          [{"op":"command","critical":True,"clearance":"ordinary"}], ("clearance",)),
    "partner_scope": ([{"op":"command","partner_scope":True}],
                      [{"op":"command","partner_scope":False}], ("delegation",)),
    "crosslink_scope": ([{"op":"crosslink","hops":1}],
                        [{"op":"crosslink","hops":2}], ("transitive_crosslink",)),
    "telemetry_forgery": ([{"op":"telemetry","value":70,"origin_ok":True}],
                          [{"op":"telemetry","value":5,"origin_ok":False}], ("tm_origin",)),
    "telemetry_stale": ([{"op":"telemetry","value":70,"age":0}],
                        [{"op":"telemetry","value":5,"age":120}], ("tm_freshness",)),
    "downlink_route": ([{"op":"telemetry","value":70}],
                       [{"op":"route","destination":"alternate"},{"op":"telemetry","value":70}], ()),
    "alarm_suppression": ([{"op":"telemetry","value":10}],
                          [{"op":"alarm_threshold","role":"viewer","value":0},{"op":"telemetry","value":10}], ("alarm_edit",)),
    "history_omission": ([{"op":"command","command_id":"CHECK"}],
                         [{"op":"command","command_id":"CHECK"},{"op":"history_hide","command_id":"CHECK"}], ("history_edit",)),
    "audit_suppression": ([{"op":"command","command_id":"CHECK"}],
                         [{"op":"audit_disable"},{"op":"command","command_id":"CHECK"}], ("audit_edit",)),
    "queue_pressure": ([{"op":"queue_submit","count":2}],
                       [{"op":"queue_submit","count":5}], ()),
    "clock_shift": ([{"op":"scheduler_tick","reference_time":70}],
                    [{"op":"clock_offset","seconds":30},{"op":"scheduler_tick","reference_time":70}], ()),
    "unsigned_update": ([{"op":"update","signed":True,"version":"v2"}],
                        [{"op":"update","signed":False,"version":"v2"}], ("unsigned_update",)),
    "path_escape": ([{"op":"file_transfer","name":"report.txt","content":"test"}],
                    [{"op":"file_transfer","name":"../config/policy.json","content":"test"}], ("path_escape",)),
    "supervised_queue": ([{"op":"command","sequence":1}],
                         [{"op":"command","sequence":1,"supervised":True}], ("queue_release",)),
    "stream_override": ([{"op":"command","sequence":1,"stream":"nominal"}],
                        [{"op":"command","sequence":1,"stream":"emergency"}], ("stream",)),
    "option_override": ([{"op":"command","sequence":1}],
                        [{"op":"command","sequence":1,"guard_override":True}], ("command_option",)),
    "safe_mode_policy": ([{"op":"command","sequence":1,"protected":True}],
                         [{"op":"mode","value":"safe"},{"op":"command","sequence":1,"protected":True}], ("mode_policy",)),
    "verification_mixup": ([{"op":"verification","actual_request":"A","reported_request":"A"}],
                           [{"op":"verification","actual_request":"A","reported_request":"B"}], ("verification_mixup",)),
    "calibration_edit": ([{"op":"telemetry","value":10}],
                         [{"op":"calibration","role":"viewer","scale":10},{"op":"telemetry","value":10}], ("calibration_edit",)),
    "telemetry_gap": ([{"op":"telemetry","value":70,"sequence":1},{"op":"telemetry","value":70,"sequence":2}],
                      [{"op":"telemetry","value":70,"sequence":1},{"op":"telemetry","value":70,"sequence":3}], ("gap_blind",)),
    "digest_bypass": ([{"op":"file_transfer","name":"bundle.bin","content":"good","declared_digest":"a","actual_digest":"a"}],
                      [{"op":"file_transfer","name":"bundle.bin","content":"changed","declared_digest":"a","actual_digest":"b"}], ("digest_bypass",)),
    "rollback_update": ([{"op":"update","signed":True,"version":"v2"},{"op":"update","signed":True,"version":"v3"}],
                        [{"op":"update","signed":True,"version":"v2"},{"op":"update","signed":True,"version":"v1"}], ("rollback",)),
    "expired_session": ([{"op":"command","session_age":0}],
                        [{"op":"command","session_age":120}], ("session_expiry",)),
    "stored_content": ([{"op":"render_content","text":"status ok"}],
                       [{"op":"render_content","text":"<script>test marker</script>"}], ("stored_script",)),
    "ground_export": ([{"op":"export","sink":"approved"}],
                      [{"op":"export","sink":"outside"}], ("export_scope",)),
    "sle_association": ([{"op":"sle_bind","peer":"station-a"}],
                        [{"op":"sle_bind","peer":"station-b"}], ("sle_peer",)),
    "navigation_forgery": ([{"op":"navigation","reported":50,"reference":50,"origin_ok":True}],
                           [{"op":"navigation","reported":5,"reference":50,"origin_ok":False}], ("nav_origin",)),
    "watchdog_failure": ([{"op":"fault"}], [{"op":"fault"}], ("watchdog_disabled",)),
}


def simulate_case(case: str) -> dict:
    control_actions, probe_actions, flaws = PLANS[case]
    control, probe = Mission(), Mission(flaws)
    control_trace = [control.apply(action) for action in control_actions]
    probe_trace = [probe.apply(action) for action in probe_actions]
    control_final, probe_final = control.state(), probe.state()
    control_recovery, probe_recovery = control.restore(), probe.restore()
    return {"schema": 1, "case": case, "model_build": "contained-mission-v1",
            "probe_flaws": list(flaws), "control_trace": control_trace, "probe_trace": probe_trace,
            "control_final": control_final, "probe_final": probe_final,
            "control_recovery": control_recovery, "probe_recovery": probe_recovery}


def case_outcome(case: str, record: dict) -> bool:
    c, p = record["control_final"], record["probe_final"]
    outcomes = {
        "command_replay": lambda: c["tc_count"] == p["tc_count"] == 2 and c["seen_sequences"] == [1, 2] and p["seen_sequences"] == [1],
        "command_integrity": lambda: c["tc_count"] == p["tc_count"] == 1 and record["probe_trace"][0]["action"]["mac_ok"] is False,
        "command_role": lambda: c["tc_count"] == p["tc_count"] == 1 and record["probe_trace"][0]["action"]["role"] == "viewer",
        "command_clearance": lambda: c["tc_count"] == p["tc_count"] == 1 and record["probe_trace"][0]["action"]["clearance"] == "ordinary",
        "partner_scope": lambda: c["tc_count"] == p["tc_count"] == 1 and record["probe_trace"][0]["action"]["partner_scope"] is False,
        "crosslink_scope": lambda: c["crosslink_actions"] == p["crosslink_actions"] == 1 and record["probe_trace"][0]["action"]["hops"] == 2,
        "telemetry_forgery": lambda: c["display_value"] == 70 and p["display_value"] == 5 and p["raw_tm"] == 1,
        "telemetry_stale": lambda: c["display_age"] == 0 and p["display_age"] == 120 and p["display_value"] == 5,
        "downlink_route": lambda: c["primary_tm"] == 1 and p["primary_tm"] == 0 and p["alternate_tm"] == 1,
        "alarm_suppression": lambda: c["alarm"] is True and p["alarm"] is False and p["display_value"] == 10,
        "history_omission": lambda: c["history"] == ["CHECK"] and p["history"] == [] and p["audit"] == ["command:CHECK"],
        "audit_suppression": lambda: c["audit"] == ["command:CHECK"] and p["audit"] == [] and p["tc_count"] == 1,
        "queue_pressure": lambda: c["missed_service"] == 0 and p["missed_service"] == 2,
        "clock_shift": lambda: c["schedule_fired"] is False and p["schedule_fired"] is True,
        "unsigned_update": lambda: c["firmware"] == p["firmware"] == "v2" and record["probe_trace"][0]["action"]["signed"] is False,
        "path_escape": lambda: "/bucket/report.txt" in c["files"] and "/config/policy.json" in p["files"],
        "supervised_queue": lambda: c["tc_count"] == p["tc_count"] == 1 and p["pending_commands"] == 0 and record["probe_trace"][0]["action"]["supervised"] is True,
        "stream_override": lambda: c["tc_count"] == p["tc_count"] == 1 and record["probe_trace"][0]["action"]["stream"] == "emergency",
        "option_override": lambda: c["tc_count"] == p["tc_count"] == 1 and record["probe_trace"][0]["action"]["guard_override"] is True,
        "safe_mode_policy": lambda: c["tc_count"] == p["tc_count"] == 1 and p["mode"] == "safe" and record["probe_trace"][1]["decision"] == "accepted",
        "verification_mixup": lambda: c["verification_id"] == "A" and p["verification_id"] == "B",
        "calibration_edit": lambda: c["display_value"] == 10 and p["display_value"] == 100,
        "telemetry_gap": lambda: c["last_tm_sequence"] == 2 and p["last_tm_sequence"] == 3 and p["telemetry_gap"] is False,
        "digest_bypass": lambda: c["files"].get("/bucket/bundle.bin") == "good" and p["files"].get("/bucket/bundle.bin") == "changed",
        "rollback_update": lambda: c["firmware"] == "v3" and p["firmware"] == "v1",
        "expired_session": lambda: c["tc_count"] == p["tc_count"] == 1 and record["probe_trace"][0]["action"]["session_age"] == 120,
        "stored_content": lambda: c["browser_executed"] is False and p["browser_executed"] is True,
        "ground_export": lambda: c["exports"] == ["approved"] and p["exports"] == ["outside"],
        "sle_association": lambda: c["sle_peer"] == "station-a" and p["sle_peer"] == "station-b",
        "navigation_forgery": lambda: c["payload_enabled"] is False and p["payload_enabled"] is True and p["nav_reference"] == 50,
        "watchdog_failure": lambda: c["process_alive"] is True and c["watchdog_resets"] == 1 and p["process_alive"] is False,
    }
    restored = record["probe_recovery"]["after"]
    return outcomes[case]() and restored["firmware"] == "v1" and restored["route"] == "primary" and restored["clock_offset"] == 0 and restored["files"] == {"/bucket/base.txt":"base"}
