"""Export allowlisted packet metadata from the disposable native baseline."""

import json
import subprocess
import xml.etree.ElementTree as ET

CAPTURES = {
    "native-n4.pcapng": "pfcp",
    "n3-capture.pcapng": "gtp && icmp",
    "n6-upf-capture.pcapng": "icmp",
    "n6-dn-capture.pcapng": "icmp",
}
FIELDS = {
    "frame.number", "frame.time_epoch", "ip.src", "ip.dst",
    "gtp.message", "gtp.teid", "icmp.type", "icmp.ident", "icmp.seq",
    "pfcp.msg_type", "pfcp.ie_type", "pfcp.seid", "pfcp.seqno",
    "pfcp.cause", "pfcp.pdr_id", "pfcp.far_id", "pfcp.source_interface",
    "pfcp.dst_interface", "pfcp.f_teid.teid", "pfcp.f_teid.ipv4_addr",
    "pfcp.ue_ip_addr_ipv4", "pfcp.f_seid.seid", "pfcp.f_seid.ipv4",
    "pfcp.outer_hdr_desc", "pfcp.outer_hdr_creation.teid",
    "pfcp.outer_hdr_creation.ipv4", "pfcp.apply_action",
    "pfcp.apply_action.forw", "pfcp.apply_action.drop",
}


def project(element):
    """Keep occurrence order and nested IE boundaries without copying raw values."""
    children = [entry for child in element for entry in project(child)]
    name = element.get("name")
    if name in FIELDS and element.get("show") is not None:
        return [{"field": name, "value": element.get("show"), "children": children}]
    if children and element.tag in {"field", "proto"}:
        # Anonymous groups in PDML can contain different instances of the same IE.
        return [{"group": name or "", "children": children}]
    return children


def decode_capture(path, display_filter, *, timeout=3):
    if not 0 < path.stat().st_size <= 2 * 1024 * 1024:
        raise ValueError(f"Unexpected capture size: {path.name}")
    data = subprocess.check_output(
        ["tshark", "-n", "-r", str(path), "-Y", display_filter, "-T", "pdml"],
        stderr=subprocess.DEVNULL, timeout=timeout,
    )
    rows = [project(packet) for packet in ET.fromstring(data)]
    if not rows:
        raise ValueError(f"No matching packets: {path.name}")
    return rows


def export_packets(trial, destination):
    for capture, display_filter in CAPTURES.items():
        path = trial / capture
        rows = decode_capture(path, display_filter, timeout=12)
        with (destination / f"{path.stem}.json").open("x") as output:
            json.dump(rows, output, indent=2)
            output.write("\n")


def packet_fields(nodes):
    """Return repeated fields in wire order, including outer and inner IPs."""
    for node in nodes:
        if "field" in node:
            yield node["field"], node["value"]
        yield from packet_fields(node["children"])


def correlate_echoes(captures, *, ue_ip, endpoint_ip, ran_n3, upf_n3):
    """Match a bounded baseline's ICMP identities across N3 and both N6 views."""
    from decimal import Decimal

    names = ("n3-capture", "n6-upf-capture", "n6-dn-capture")
    paths = {}
    for name in names:
        paths[name] = {}
        for packet in captures[name]:
            fields = {}
            for field, value in packet_fields(packet):
                fields.setdefault(field, []).append(value)
            source, target = fields["ip.src"][-1], fields["ip.dst"][-1]
            if {source, target} != {ue_ip, endpoint_ip}:
                continue
            key = (source, target, *(fields[field][0] for field in
                   ("icmp.type", "icmp.ident", "icmp.seq")))
            if key in paths[name]:
                raise ValueError(f"Duplicate packet identity on {name}")
            paths[name][key] = fields
    if not paths[names[0]] or any(paths[name].keys() != paths[names[0]].keys() for name in names[1:]):
        raise ValueError("Incomplete cross-interface packet correspondence")
    matched = []
    tunnels = {"uplink": set(), "downlink": set()}
    for key, n3 in paths[names[0]].items():
        uplink = key[0] == ue_ip
        direction = "uplink" if uplink else "downlink"
        expected = (ran_n3, upf_n3) if uplink else (upf_n3, ran_n3)
        if (n3["ip.src"][0], n3["ip.dst"][0]) != expected or len(n3["gtp.teid"]) != 1:
            raise ValueError("Unexpected directional tunnel tuple")
        teid = n3["gtp.teid"][0]
        if not int(teid, 0):
            raise ValueError("Unexpected zero TEID")
        tunnels[direction].add(teid)
        times = {name: paths[name][key]["frame.time_epoch"][0] for name in names}
        n3_time, *n6_times = map(Decimal, times.values())
        if (uplink and n3_time > min(n6_times)) or (not uplink and n3_time < max(n6_times)):
            raise ValueError("Packet capture clocks contradict direction")
        matched.append({"inner": key, "outer": expected, "teid": teid, "timestamps": times})
    if any(len(values) != 1 for values in tunnels.values()):
        raise ValueError("Expected one current tunnel per direction")
    return matched
