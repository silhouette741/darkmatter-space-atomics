# External adapter template

This package is a working DarkMatter API v1 plugin. It implements the replay case on a local in-process fixture and saves exact command bytes plus a separate event record. Install it after DarkMatter, create a profile, and run the commands in DarkMatter's quickstart.

To connect a real engineering setup, replace `command()` and the fixture event loop in `my_lab_adapter/__init__.py` with your target's command transport and independent observer. Keep the profile's `target_id` and `build_id` bound to the returned result. Implement `review()` from saved raw bytes and target events, not from `result.json` alone. Declare only capabilities the adapter actually supports.

The example's proof tier is `local_adapter_template_fixture`. It is not a spacecraft or cFS execution result.
