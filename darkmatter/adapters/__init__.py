"""Explicit built-in adapters. External adapters use darkmatter.adapters entry points."""

BUILTIN = {
    "contained-mission": "darkmatter.adapters.simlab:ContainedMissionAdapter",
    "flatsat-archive": "darkmatter.adapters.flatsat_archive:FlatSatArchiveAdapter",
    "cfs-sample": "darkmatter.adapters.cfs_sample:CfsSampleAdapter",
    "cfs-sample-v2": "darkmatter.adapters.cfs_v2:CfsSampleV2Adapter",
    "cfs-view-v2": "darkmatter.adapters.cfs_view_v2:CfsViewV2Adapter",
    "cfs-errin-v1": "darkmatter.adapters.cfs_errin_v1:CfsErrinV1Adapter",
    "cfs-selected-tm-v1": "darkmatter.adapters.cfs_selected_tm_v1:CfsSelectedTmV1Adapter",
    "cfs-event-v1": "darkmatter.adapters.cfs_event_v1:CfsEventV1Adapter",
    "yamcs-link-v1": "darkmatter.adapters.yamcs_link_v1:YamcsLinkV1Adapter",
    "fprime-event-v1": "darkmatter.adapters.fprime_event_v1:FprimeEventV1Adapter",
}
