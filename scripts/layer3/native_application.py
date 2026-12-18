"""Admission for snapshots from an independently reviewed native state source.

The private harness supplies trusted source pins and reads each source directly.
Snapshot fields are consistency checks and do not authenticate a producer.
"""
from dataclasses import dataclass

from scripts.assurance.model import timestamp
from scripts.layer3.native_sctp import Endpoint


@dataclass(frozen=True)
class Source:
    role: str
    endpoint: Endpoint
    schema: str
    review_id: str
    scope: str
    association: str


@dataclass(frozen=True)
class Snapshot:
    role: str
    pid: int
    start_ticks: int
    netns: str
    schema: str
    scope: str
    association: str
    observed_at: float
    state: str


@dataclass(frozen=True)
class Transport:
    endpoints: frozenset[Endpoint]
    scope: str
    association: str
    observed_at: float
    state: str


STATES = {'amf-ngap': {'UP', 'DOWN'}, 'cu-ngap': {'UP', 'DOWN'},
          'cu-f1ap': {'UP', 'DOWN'}, 'du-f1ap': {'UP', 'DOWN'},
          'cu-f1ap-retired': {'RETIRED'},
          'du-cell': {'ACTIVE', 'INACTIVE'},
          'ue-rrc': {'CONNECTED', 'IDLE', 'INACTIVE'},
          'ue-nas': {'REGISTERED', 'DEREGISTERED', 'REGISTERING', 'DEREGISTERING', 'SERVICE_REQUEST'},
          'amf-ue-registration': {'REGISTERED', 'DEREGISTERED'},
          'amf-ue-cm': {'CONNECTED', 'IDLE'},
          'cu-ue-rrc': {'CONNECTED', 'INACTIVE', 'IDLE'},
          'cu-ue-ran-id': {'BOUND', 'RETIRED'}, 'cu-ue-amf-id': {'BOUND', 'RETIRED'},
          'amf-ue-ran-id': {'BOUND', 'RETIRED'}, 'amf-ue-amf-id': {'BOUND', 'RETIRED'},
          'smf-pdu-state': {'ESTABLISHED', 'RETIRED'}, 'smf-pdu-psi': {'BOUND'},
          'smf-local-seid': {'BOUND'}, 'smf-peer-seid': {'BOUND'}}


def verify(source, sample, current, *, now):
    """A value is usable only for its reviewed role and current generation."""
    if source.role not in STATES or source.endpoint != current or sample is None:
        return 'UNKNOWN'
    if not all(isinstance(x, str) and x for x in
               (source.review_id, source.schema, source.scope, source.association)):
        return 'UNKNOWN'
    claimed = (sample.role, sample.pid, sample.start_ticks, sample.netns,
               sample.schema, sample.scope, sample.association)
    bound = (source.role, current.pid, current.start_ticks, current.netns,
             source.schema, source.scope, source.association)
    try:
        age = timestamp(now) - timestamp(sample.observed_at)
    except (TypeError, ValueError):
        return 'UNKNOWN'
    if claimed != bound or not 0 <= age <= 10 or sample.state not in STATES[source.role]:
        return 'UNKNOWN'
    return sample.state


def association(left, right, *, transport, now):
    """Require two reviewed peers, then reconcile their independent SCTP result.

    Each peer argument holds its pinned source, sample and revalidated endpoint.
    The supplied transport is the independently observed association state.
    """
    ls, lsample, lc = left
    rs, rsample, rc = right
    roles = {ls.role, rs.role}
    if roles not in ({'amf-ngap', 'cu-ngap'}, {'cu-f1ap', 'du-f1ap'}):
        return 'UNKNOWN'
    if (ls.scope != rs.scope or ls.association != rs.association or
            lc.netns != rc.netns or lc.pid == rc.pid):
        return 'UNKNOWN'
    lstate = verify(*left, now=now)
    rstate = verify(*right, now=now)
    if 'UNKNOWN' in (lstate, rstate) or not isinstance(transport, Transport):
        return 'UNKNOWN'
    if (transport.endpoints != frozenset((lc, rc)) or transport.scope != ls.scope or
            transport.association != ls.association):
        return 'UNKNOWN'
    try:
        sampled = timestamp(transport.observed_at)
        if not 0 <= timestamp(now) - sampled <= 10 or max(
                abs(sampled - timestamp(sample.observed_at)) for sample in (lsample, rsample)) > 10:
            return 'UNKNOWN'
    except (TypeError, ValueError):
        return 'UNKNOWN'
    if lstate == rstate == transport.state == 'DOWN':
        return 'FAILED'
    if lstate == rstate == transport.state == 'UP':
        return 'HEALTHY'
    return 'UNKNOWN'
