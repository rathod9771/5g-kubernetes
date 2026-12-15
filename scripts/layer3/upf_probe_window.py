"""Evaluate one direction of a qualified disposable UPF probe window.

The capture reader must independently verify capture completeness and current
control/endpoint health before constructing a window. This module neither
authenticates a producer nor submits assurance events.
"""

from dataclasses import dataclass
from math import isfinite


@dataclass(frozen=True)
class SessionPin:
    generation: str
    namespace: str
    pdu_session: int
    smf_seid: int
    upf_seid: int
    ue_ip: str
    n3_source: str
    n3_destination: str
    teid: int


@dataclass(frozen=True)
class ProbeWindow:
    session: SessionPin
    observed_at: float
    ingress: frozenset
    egress: frozenset
    receiver: frozenset
    complete: bool
    control_healthy: bool
    endpoint_healthy: bool


def assess(window, expected, *, now, max_age, minimum_probes, minimum_missing):
    """Return UNKNOWN, HEALTHY or a forwarding-boundary degradation candidate."""
    if (type(minimum_probes) is not int or type(minimum_missing) is not int
            or not 1 <= minimum_missing <= minimum_probes
            or not isfinite(max_age) or max_age <= 0):
        raise ValueError("Invalid external observation window settings")
    if (window.session != expected or not isfinite(now) or not isfinite(window.observed_at)
            or not 0 <= now - window.observed_at <= max_age
            or not all(value is True for value in (
                window.complete, window.control_healthy, window.endpoint_healthy))):
        return "UNKNOWN"
    if (len(window.ingress) < minimum_probes
            or not window.egress <= window.ingress
            or window.receiver != window.egress):
        return "UNKNOWN"
    missing = len(window.ingress - window.egress)
    if missing == 0:
        return "HEALTHY"
    if missing >= minimum_missing:
        return "DEGRADED_CANDIDATE"
    return "UNKNOWN"
