"""Fail-closed capture health for single-interface disposable dumpcap files."""

import struct


def capture_health(path, capture_exit):
    """Require a closed capture, complete blocks and explicit zero capture drops."""
    if capture_exit != 0 or not 0 < path.stat().st_size <= 2 * 1024 * 1024:
        raise ValueError("Capture did not close successfully within its size bound")
    data = path.read_bytes()
    if data[:4] != b"\x0a\x0d\x0d\x0a":
        raise ValueError("Expected pcapng")
    order = {b"\x4d\x3c\x2b\x1a": "<", b"\x1a\x2b\x3c\x4d": ">"}.get(data[8:12])
    if order is None:
        raise ValueError("Unknown pcapng byte order")
    offset = packets = interfaces = 0
    counters = None
    while offset < len(data):
        if len(data) - offset < 12:
            raise ValueError("Truncated pcapng block")
        kind, length = struct.unpack_from(order + "II", data, offset)
        end = offset + length
        if (length < 12 or length % 4 or end > len(data)
                or struct.unpack_from(order + "I", data, end - 4)[0] != length):
            raise ValueError("Invalid pcapng block length")
        if kind == 0x0A0D0D0A and offset:
            raise ValueError("Multiple capture sections")
        if kind == 1:
            interfaces += 1
        if kind == 6:
            if (counters is not None or length < 32
                    or struct.unpack_from(order + "I", data, offset + 8)[0] != 0):
                raise ValueError("Ambiguous packet interface or statistics boundary")
            captured, original = struct.unpack_from(order + "II", data, offset + 20)
            if captured != original or 32 + (captured + 3) // 4 * 4 > length:
                raise ValueError("Truncated capture packet")
            packets += 1
        if kind == 5:
            if (counters is not None or length < 24
                    or struct.unpack_from(order + "I", data, offset + 8)[0] != 0):
                raise ValueError("Ambiguous capture statistics")
            counters = {}
            cursor = offset + 20
            while cursor < end - 4:
                code, size = struct.unpack_from(order + "HH", data, cursor)
                start = cursor + 4
                cursor = start + (size + 3) // 4 * 4
                if cursor > end - 4:
                    raise ValueError("Truncated capture statistics")
                if code == 0:
                    if size or cursor != end - 4:
                        raise ValueError("Invalid statistics termination")
                    break
                if code in (4, 5, 7):
                    if size != 8 or code in counters:
                        raise ValueError("Invalid or duplicate capture counter")
                    counters[code] = struct.unpack_from(order + "Q", data, start)[0]
        offset = end
    if (interfaces != 1 or not packets or counters is None or counters.get(4) != packets
            or counters.get(5) != 0 or counters.get(7, 0) != 0):
        raise ValueError("Capture completeness or zero-drop evidence unavailable")
    return {"packets": packets, "interface_drops": counters[5], "os_drops": counters.get(7)}
