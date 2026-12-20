"""API v1 wrapper for the pinned cFS sample replay trial."""

from __future__ import annotations

from darkmatter.adapters.cfs_sample import CfsSampleAdapter
from darkmatter.core import DarkMatterError, RunContext, contract


class CfsSampleV2Adapter:
    api_version = 1
    adapter_id = "cfs-sample-v2"
    environment = "isolated_cfs_sample_udp"
    active_target = True
    capabilities = ("command.sequence",)

    def run(self, context: RunContext) -> dict:
        if context.atomic.get("case") != "command_replay":
            raise DarkMatterError("cFS sample v2 supports the replay atomic only")
        legacy = RunContext(context.output, context.workspace, context.target, contract())
        result = CfsSampleAdapter().run(legacy)
        result["adapter_id"] = self.adapter_id
        result["atomic_id"] = context.atomic["id"]
        result["sparta_id"] = context.atomic["sparta_id"]
        result["proof_tier"] = "separate_stack_sample_udp_bounded"
        return result

    def review(self, context: RunContext, result: dict) -> dict[str, bool]:
        checks = CfsSampleAdapter().review(context, result)
        checks["v2_atomic_binding"] = (context.atomic.get("case") == "command_replay"
                                       and result["atomic_id"] == context.atomic["id"]
                                       and result["sparta_id"] == context.atomic["sparta_id"])
        return checks
