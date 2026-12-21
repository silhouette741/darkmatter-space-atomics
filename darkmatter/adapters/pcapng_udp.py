"""Small strict reader for Ethernet/IPv4/UDP packets in saved pcapng evidence.

This covers the contained cFS captures; unsupported link types fail explicitly.
It does not capture traffic or interpret mission packets.
"""

from __future__ import annotations

import ipaddress
import struct
from pathlib import Path


def _options(raw: bytes) -> dict[int, bytes]:
    values = {}
    offset = 0
    while offset + 4 <= len(raw):
        code, size = struct.unpack_from("<HH", raw, offset)
        offset += 4
        if code == 0:
            if size != 0:
                raise ValueError("invalid pcapng option terminator")
            return values
        if offset + size > len(raw):
            raise ValueError("truncated pcapng option")
        values[code] = raw[offset:offset + size]
        offset += (size + 3) & ~3
    return values


def _ethernet_udp(raw: bytes) -> dict:
    if len(raw) < 14:
        raise ValueError("truncated Ethernet packet")
    kind = int.from_bytes(raw[12:14], "big")
    offset = 14
    while kind in (0x8100, 0x88A8):
        if len(raw) < offset + 4:
            raise ValueError("truncated VLAN header")
        kind = int.from_bytes(raw[offset + 2:offset + 4], "big")
        offset += 4
    if kind != 0x0800 or len(raw) < offset + 20:
        raise ValueError("unsupported pcapng network packet")
    version_ihl = raw[offset]
    ihl = (version_ihl & 0x0F) * 4
    if version_ihl >> 4 != 4 or ihl < 20 or len(raw) < offset + ihl:
        raise ValueError("invalid IPv4 header")
    ip_size = int.from_bytes(raw[offset + 2:offset + 4], "big")
    if (raw[offset + 9] != 17 or ip_size < ihl + 8
            or len(raw) < offset + ip_size
            or int.from_bytes(raw[offset + 6:offset + 8], "big") & 0x1FFF):
        raise ValueError("unsupported IPv4 UDP packet")
    source = str(ipaddress.IPv4Address(raw[offset + 12:offset + 16]))
    destination = str(ipaddress.IPv4Address(raw[offset + 16:offset + 20]))
    udp_at = offset + ihl
    dest_port = int.from_bytes(raw[udp_at + 2:udp_at + 4], "big")
    udp_size = int.from_bytes(raw[udp_at + 4:udp_at + 6], "big")
    if udp_size < 8 or udp_size > ip_size - ihl:
        raise ValueError("invalid UDP length")
    return {"source": source, "destination": destination,
            "destination_port": dest_port,
            "payload": raw[udp_at + 8:udp_at + udp_size]}


def read_udp(path: Path) -> list[dict]:
    """Return captured packets in capture order, with nanosecond epoch text."""
    data = Path(path).read_bytes()
    offset = 0
    interfaces: list[tuple[int, int]] = []
    packets = []
    saw_section = False
    while offset < len(data):
        if offset + 12 > len(data):
            raise ValueError("truncated pcapng block")
        kind, length = struct.unpack_from("<II", data, offset)
        if length < 12 or length % 4 or offset + length > len(data):
            raise ValueError("invalid pcapng block length")
        if struct.unpack_from("<I", data, offset + length - 4)[0] != length:
            raise ValueError("pcapng block length mismatch")
        body = data[offset + 8:offset + length - 4]
        if kind == 0x0A0D0D0A:
            if saw_section or body[:4] != b"\x4d\x3c\x2b\x1a":
                raise ValueError("unsupported pcapng section")
            saw_section = True
        elif not saw_section:
            raise ValueError("pcapng section missing")
        elif kind == 1:
            if len(body) < 8:
                raise ValueError("truncated pcapng interface")
            linktype = struct.unpack_from("<H", body)[0]
            options = _options(body[8:])
            resolution = options.get(9, b"\x06")
            if len(resolution) != 1:
                raise ValueError("invalid pcapng timestamp resolution")
            units = (2 ** (resolution[0] & 0x7F) if resolution[0] & 0x80
                     else 10 ** resolution[0])
            interfaces.append((linktype, units))
        elif kind == 6:
            if len(body) < 20:
                raise ValueError("truncated pcapng enhanced packet")
            interface, high, low, captured, original = struct.unpack_from("<IIIII", body)
            if interface >= len(interfaces) or captured > original or len(body) < 20 + captured:
                raise ValueError("invalid pcapng packet fields")
            linktype, units = interfaces[interface]
            if linktype != 1:
                raise ValueError("unsupported pcapng link type")
            tick = (high << 32) | low
            ns = tick * 1_000_000_000 // units
            packet = _ethernet_udp(body[20:20 + captured])
            packet["epoch_seconds"] = f"{ns // 1_000_000_000}.{ns % 1_000_000_000:09}"
            packets.append(packet)
        offset += length
    if not saw_section or not interfaces or not packets:
        raise ValueError("pcapng capture has no supported packets")
    return packets
