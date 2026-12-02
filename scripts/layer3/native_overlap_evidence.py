"""Strictly validate two independently finalized, overlapping native capture windows.

This helper consumes already closed and verified pcapng segments. It never
controls a network interface, changes an alarm policy, or installs fault rules.
"""

from decimal import Decimal

from scripts.layer3.native_packet_export import packet_fields
from scripts.layer3.native_probe_ledger import ProbeLedger, Segment

TAPS = ("n3", "n6-upf", "n6-dn")
PHASES = ("a", "b")
CAPTURE_FILES = tuple(f"native-{tap}-window-{phase}.pcapng"
                      for phase in PHASES for tap in TAPS)
PROCESSES = tuple(f"native-{tap}-window-{phase}"
                  for phase in PHASES for tap in TAPS)
FILTERS = {"n3": "gtp && icmp", "n6-upf": "icmp", "n6-dn": "icmp"}


def _positive_number(value):
    result = Decimal(str(value))
    if not result.is_finite() or result <= 0:
        raise ValueError("Invalid capture timestamp")
    return result


def _observations(rows, tap, *, ue_ip, endpoint_ip, ran_n3, upf_n3, teids):
    """Return ICMP keys and times; reject contradictory tunnel attribution."""
    result = []
    for packet in rows:
        fields = {}
        for field, value in packet_fields(packet):
            fields.setdefault(field, []).append(value)
        try:
            src, dst = fields["ip.src"][-1], fields["ip.dst"][-1]
            if {src, dst} != {ue_ip, endpoint_ip}:
                continue
            key = (src, dst, *(fields[name][0] for name in
                    ("icmp.type", "icmp.ident", "icmp.seq")))
            # Either endpoint initiates a probe. Address order determines
            # tunnel direction, while ICMP type distinguishes request and reply.
            if key[2] not in {"0", "8"}:
                raise ValueError("Unexpected ICMP probe type")
            if tap == "n3":
                outer = ((ran_n3, upf_n3) if src == ue_ip
                         else (upf_n3, ran_n3))
                if ((fields["ip.src"][0], fields["ip.dst"][0]) != outer
                        or len(fields["gtp.teid"]) != 1
                        or int(fields["gtp.teid"][0], 0) != int(
                            teids["uplink" if src == ue_ip else "downlink"], 0)):
                    raise ValueError("Wrong native tunnel identity")
            at = _positive_number(fields["frame.time_epoch"][0])
        except (KeyError, IndexError, TypeError) as error:
            raise ValueError("Incomplete native packet metadata") from error
        result.append((key, at))
    return tuple(result)


def verify_overlap(records, *, owner, ue_ip, endpoint_ip, ran_n3, upf_n3,
                   teids, match_delay=Decimal("1"), minimum_each_direction=2):
    """Require overlapping per-tap coverage and delivered packets on both sides.

    records: {capture-process-name: {start, end, health, rows}} where health
    originated from native_capture_health.capture_health on the closed file.
    """
    if set(records) != set(PROCESSES):
        raise ValueError("Incomplete native overlap capture set")
    if not isinstance(minimum_each_direction, int) or minimum_each_direction < 2:
        raise ValueError("Insufficient native overlap probe requirement")

    segments = {}
    packet_keys = set()
    for phase in PHASES:
        for tap in TAPS:
            name = f"native-{tap}-window-{phase}"
            record = records[name]
            start, end = _positive_number(record["start"]), _positive_number(record["end"])
            health = record["health"]
            if (start >= end or not isinstance(health, dict)
                    or type(health.get("packets")) is not int or health["packets"] <= 0
                    or health.get("interface_drops") != 0
                    or health.get("os_drops") not in (None, 0)):
                raise ValueError("Unverified capture accounting")
            observations = _observations(record["rows"], tap, ue_ip=ue_ip,
                                         endpoint_ip=endpoint_ip,
                                         ran_n3=ran_n3, upf_n3=upf_n3, teids=teids)
            if not observations:
                raise ValueError("No native experiment probes in segment")
            segments[name] = Segment(tap, owner, start, end, observations, True)
            packet_keys.update(k for k, _ in observations)

    common_start = max(segments[f"native-{tap}-window-a"].start for tap in TAPS)
    common_end = min(segments[f"native-{tap}-window-b"].end for tap in TAPS)
    overlap_start = max(segments[f"native-{tap}-window-b"].start for tap in TAPS)
    overlap_end = min(segments[f"native-{tap}-window-a"].end for tap in TAPS)
    if not common_start < overlap_start < overlap_end < common_end:
        raise ValueError("Native capture windows lack common verified overlap")

    reports = {}
    for direction, ordered_taps, ingress_src in (
        ("uplink", ("n3", "n6-upf", "n6-dn"), ue_ip),
        ("downlink", ("n6-dn", "n6-upf", "n3"), endpoint_ip),
    ):
        ledger = ProbeLedger(ordered_taps, owner, match_delay)
        for phase in PHASES:
            for tap in ordered_taps:
                ledger.add(segments[f"native-{tap}-window-{phase}"])
        keys = {key for key in packet_keys if key[0] == ingress_src}
        early = {key for key in keys if key in ledger.observations
                 and ledger.observations[key].get(ordered_taps[0], common_end)
                 < overlap_start}
        late = {key for key in keys if key in ledger.observations
                and ledger.observations[key].get(ordered_taps[0], common_start)
                > overlap_end}
        if (len(keys) < minimum_each_direction or not early or not late):
            raise ValueError("Native probes did not span the capture boundaries")
        decisions = {key: ledger.evaluate(key, controls_healthy=True) for key in keys}
        if any(state != "DELIVERED" for state in decisions.values()):
            raise ValueError("Inconclusive native cross-window packet attribution")
        reports[direction] = {"delivered": len(decisions),
                              "early_probes": len(early), "late_probes": len(late)}
    return {"decision": "HEALTHY", "overlap_start": str(overlap_start),
            "overlap_end": str(overlap_end), "directions": reports,
            "captures": {name: {"start": str(record["start"]),
                                "end": str(record["end"]),
                                "health": record["health"]}
                         for name, record in records.items()}}
