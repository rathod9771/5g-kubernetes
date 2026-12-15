"""Bounded native UPF admission from independently finalized probe epochs."""

from decimal import Decimal
import time

from scripts.layer3.native_overlap_evidence import _observations
from scripts.layer3.native_packet_export import correlate_echoes
from scripts.layer3.native_probe_ledger import ProbeLedger, Segment


TAPS = ("n3", "n6-upf", "n6-dn")


def evaluate_epoch(records, owner, ue_ip, teids, probe_id, *, degraded):
    if not degraded:
        packets = correlate_echoes(
            {"n3-capture": records["n3"]["rows"], "n6-upf-capture": records["n6-upf"]["rows"],
             "n6-dn-capture": records["n6-dn"]["rows"]},
            ue_ip=ue_ip, endpoint_ip="192.0.2.2", ran_n3="10.77.0.1", upf_n3="10.77.0.2")
        if sum(int(p["inner"][3], 0) == probe_id for p in packets) != 4:
            raise ValueError("UPF_RESTORATION_SELECTED_PACKETS_UNKNOWN")
        for direction, sender in (("uplink", "10.77.0.1"), ("downlink", "10.77.0.2")):
            if {p["teid"] for p in packets if p["outer"][0] == sender} != {teids[direction]}:
                raise ValueError("UPF_RESTORATION_TUNNEL_CHANGED")
        return packets
    ledger = ProbeLedger(TAPS, owner, Decimal("1"))
    controls = []
    selected = {}
    for tap in TAPS:
        record = records[tap]
        rows = _observations(record["rows"], tap, ue_ip=ue_ip, endpoint_ip="192.0.2.2",
                             ran_n3="10.77.0.1", upf_n3="10.77.0.2", teids=teids)
        probes = tuple((key, at) for key, at in rows if int(key[3], 0) == probe_id)
        if any(key[0] != ue_ip or key[2] != "8" for key, _ in probes):
            raise ValueError("UPF_DEGRADED_EPOCH_CONTRADICTORY_DELIVERY")
        controls.append({k for k, _ in rows if int(k[3], 0) != probe_id})
        selected[tap] = [(key, str(at)) for key, at in probes]
        ledger.add(Segment(tap, owner, Decimal(str(record["start"])),
                           Decimal(str(record["end"])), probes, True))
    if (len(controls[0]) != 4 or any(keys != controls[0] for keys in controls)
            or len(ledger.observations) != 2
            or any(ledger.evaluate(key, controls_healthy=True) != "FORWARDING_LOSS_CANDIDATE"
                   for key in ledger.observations)):
        raise ValueError("UPF_DEGRADATION_ATTRIBUTION_UNKNOWN")
    return {"selected": selected, "reverse_controls": sorted(controls[0])}


def assess_timing(windows, *, maximum_gap):
    times = [window["observed_at"] for window in windows]
    if len(times) < 3:
        raise ValueError("Insufficient sustained qualification observations")
    gaps = [b - a for a, b in zip(times, times[1:])]
    if max(gaps) > maximum_gap or min(gaps) <= 0:
        raise ValueError("Measured UPF delivery cadence exceeds qualified bound")
    return max(gaps)
