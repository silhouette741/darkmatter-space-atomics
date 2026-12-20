"""Decode the pinned cFS v7.0.1 sample mission's UDP EVS packet shape.

This is a narrow read-only parser for the saved lab captures, not a general
cFE/CCSDS decoder or a conformance claim.
"""

NOOP_TEXT = b"SAMPLE: NOOP command"


def decode_evs(raw: bytes) -> tuple[int, bytes, bytes]:
    if (not isinstance(raw, bytes) or len(raw) != 172 or raw[:2] != b"\x08\x08"
            or int.from_bytes(raw[2:4], "big") & 0xc000 != 0xc000
            or int.from_bytes(raw[4:6], "big") + 7 != len(raw)):
        raise ValueError("captured UDP payload is not the pinned cFS EVS packet shape")
    app = raw[16:36].split(b"\x00", 1)[0]
    message = raw[48:].split(b"\x00", 1)[0]
    if not app or not message:
        raise ValueError("captured cFS EVS packet lacks app or event text")
    if NOOP_TEXT in raw and not (app == b"SAMPLE_APP" and message.startswith(NOOP_TEXT)):
        raise ValueError("sample no-op text is outside its expected cFS event field")
    return int.from_bytes(raw[2:4], "big") & 0x3fff, app, message


def is_sample_noop(raw: bytes) -> bool:
    _, app, message = decode_evs(raw)
    return app == b"SAMPLE_APP" and message.startswith(NOOP_TEXT)
