"""Read-only process and local session-path observations for native C-RAN."""
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import select
import subprocess
import time

from scripts.assurance.model import timestamp
from scripts.layer3.fixture_user_plane import current_ue_interface
from scripts.layer3.native_application import verify
from scripts.layer3.native_sctp import Endpoint


@dataclass(frozen=True)
class Session:
    interface: str
    ifindex: int
    address: str
    pfcp_sequence: int
    response_at: float


def _address_rows():
    return json.loads(subprocess.check_output(
        ['/usr/sbin/ip', '-j', 'address', 'show'], timeout=2))


def _owned_tuns(pid):
    root = Path('/proc') / str(pid)
    found = set()
    for fd in (root / 'fd').iterdir():
        try:
            if os.readlink(fd) != '/dev/net/tun':
                continue
            with (root / 'fdinfo' / fd.name).open() as stream:
                info = stream.read(4096)
        except FileNotFoundError:
            continue
        found.update(re.findall(r'^iff:\s*(oaitun_ue[0-9]+)$', info, re.M))
    return found


def _fresh_pfcp(rows, address, now):
    """Find one accepted establishment with reciprocal peers and a matching sequence."""
    if not isinstance(rows, list) or len(rows) > 8192:
        raise ValueError('Invalid PFCP capture size')
    requests, responses = set(), set()
    for row in rows:
        kind = row.get('pfcp.msg_type')
        pair = (row.get('ip.src'), row.get('ip.dst'))
        if (kind, pair) not in (
            ('50', ('10.77.0.1', '10.77.0.2')), ('51', ('10.77.0.2', '10.77.0.1')),
        ):
            continue
        at = timestamp(float(row['frame.time_epoch']))
        if not 0 <= now - at <= 20:
            continue
        raw_seq = row.get('pfcp.seqno', '')
        if not re.fullmatch(r'[0-9]{1,8}', raw_seq) or not 0 <= int(raw_seq) < 2**24:
            continue
        seq = int(raw_seq)
        if kind == '50' and set(row.get('pfcp.ue_ip_addr_ipv4', '').split(',')) == {address}:
            requests.add((seq, at))
        elif kind == '51':
            responses.add((seq, at, row.get('pfcp.cause')))
    matching = {(s, at, cause) for s, at, cause in responses
                if any(s == req_s and 0 <= at - req_at <= 5 for req_s, req_at in requests)}
    if len(requests) != 1 or len(matching) != 1:
        raise ValueError('Missing or ambiguous PFCP establishment')
    seq, at, cause = matching.pop()
    if cause != '1':
        raise ValueError('PFCP establishment declined')
    return seq, at


def _session(interfaces, owned, rows, now):
    # The exact address still has to occur in a successful PFCP transaction.
    allocations = {ip for row in rows for ip in row.get('pfcp.ue_ip_addr_ipv4', '').split(',') if ip}
    name, address = current_ue_interface(interfaces, allocations)
    if owned != {name}:
        raise ValueError('TUN is not uniquely owned by the verified UE')
    link, = [link for link in interfaces if link.get('ifname') == name]
    index = link.get('ifindex')
    if type(index) is not int or index < 1:
        raise ValueError('Missing TUN interface index')
    seq, at = _fresh_pfcp(rows, address, now)
    return Session(name, index, address, seq, at)


class UeObserver:
    """Own a pidfd and session baseline while the disposable harness runs."""

    def __init__(self, endpoint, *, host_netns):
        self.endpoint = endpoint
        self.host_netns = host_netns
        self.session = None
        self._pin()
        self.fd = os.pidfd_open(endpoint.pid)
        try:
            self._pin()
            if self._exited():
                raise ValueError('UE exited during pinning')
        except BaseException:
            os.close(self.fd)
            raise

    def __enter__(self):
        return self

    def __exit__(self, *_):
        os.close(self.fd)

    def _pin(self):
        ep = self.endpoint
        current = Endpoint.pin(ep.pid, ep.executable, host_netns=self.host_netns)
        if current != ep:
            raise ValueError('UE process generation changed')
        return current

    def _exited(self):
        poller = select.poll()
        poller.register(self.fd, select.POLLIN)
        events = poller.poll(0)
        if events and not events[0][1] & select.POLLIN:
            raise ValueError('Invalid pidfd state')
        return bool(events)

    def bind(self, rrc, nas, pfcp_rows, *, clock=time.time):
        """Bind live verified channels and a successful wire session for one UE."""
        if self.session is not None:
            raise ValueError('UE session already pinned')
        current = self._pin()
        rs, r = rrc
        ns, n = nas
        now = clock()
        if (rs.role, ns.role) != ('ue-rrc', 'ue-nas') or (
            rs.scope, rs.association) != (ns.scope, ns.association) or (
            verify(rs, r, current, now=now), verify(ns, n, current, now=now)
        ) != ('CONNECTED', 'REGISTERED'):
            raise ValueError('Fresh verified UE application identity missing')
        session = _session(_address_rows(), _owned_tuns(current.pid), pfcp_rows, now)
        self._pin()
        if self._exited():
            raise ValueError('UE exited during session binding')
        self.session = session
        return session

    def observe(self):
        """Distinguish kernel process exit and local path loss from application state."""
        if self.session is None or os.readlink('/proc/self/ns/net') != self.endpoint.netns:
            raise ValueError('Observer scope is unbound')
        started = time.monotonic()
        before = self._exited()
        try:
            rows = _address_rows()
            after = self._exited()
            if not after:
                self._pin()
        except (OSError, ValueError, subprocess.SubprocessError):
            return self._result('UNKNOWN', 'UNKNOWN')
        if before != after or time.monotonic() - started > 1:
            return self._result('UNKNOWN', 'UNKNOWN')
        links = [link for link in rows if link.get('ifname') == self.session.interface or
                 link.get('ifindex') == self.session.ifindex]
        path = 'REMOVED' if not links else 'UNKNOWN'
        if len(links) == 1 and (
            links[0].get('ifindex'), links[0].get('ifname')
        ) == (self.session.ifindex, self.session.interface) and any(
            ip.get('local') == self.session.address for ip in links[0].get('addr_info', [])
        ):
            path = 'PRESENT'
        return self._result('EXITED' if after else 'RUNNING', path)

    def observe_owned_path(self):
        """Observe a running UE's owned TUN without asserting NAS state."""
        try:
            endpoint = self._pin()
            observation = self.observe()
            if (observation["process"] != "RUNNING" or observation["local_path"] != "PRESENT"
                    or self.session.interface not in _owned_tuns(endpoint.pid)
                    or self._pin() != endpoint or self._exited()):
                return None
        except (OSError, ValueError):
            return None
        return OwnedPath(endpoint, self.session, observation["observed_at"])


    @staticmethod
    def _result(process, path):
        return {'process': process, 'local_path': path, 'source': 'NATIVE_KERNEL',
                'rrc': 'UNKNOWN', 'registration': 'UNKNOWN', 'pdu_current': 'UNKNOWN',
                'observed_monotonic': time.monotonic(), 'observed_at': time.time()}


@dataclass(frozen=True)
class OwnedPath:
    endpoint: Endpoint
    session: Session
    observed_at: float




@dataclass(frozen=True)
class RanUe:
    endpoint: Endpoint
    context_generation: int
    cell_handle: int
    ran_ue_ngap_id: int
    amf_ue_ngap_id: int


@dataclass(frozen=True)
class CoreUe:
    endpoint: Endpoint
    context_generation: int
    ran_ue_ngap_id: int
    amf_ue_ngap_id: int
    subscriber_tag: int


@dataclass(frozen=True)
class PduContext:
    endpoint: Endpoint
    context_generation: int
    subscriber_tag: int
    psi: int
    smf_seid: int
    upf_seid: int
    address: str


@dataclass(frozen=True)
class NetworkBinding:
    """Reviewed private-harness pins, not values inferred from matching logs."""

    scope: str
    ue: Endpoint
    ran: RanUe
    amf: CoreUe
    smf: PduContext
    session: Session


@dataclass(frozen=True)
class ContextSample:
    """A decoded sample from a separately authenticated owner channel."""

    scope: str
    context: RanUe | CoreUe | PduContext
    observed_at: float
    state: str
    cm_state: str | None = None


def project_network_context(binding, session, samples, *, current_endpoints, now):
    """Join typed context samples only against independently established pins.

    The caller must supply generation-checked sources and a reviewed binding
    from the live UE/session. No event is emitted to the alarm engine here.
    """
    unknown = {'rrc': 'UNKNOWN', 'registration': 'UNKNOWN', 'connection': 'UNKNOWN',
               'pdu_current': 'UNKNOWN'}
    ran, amf, smf = binding.ran, binding.amf, binding.smf
    owners = (ran.endpoint, amf.endpoint, smf.endpoint)
    if (not binding.scope or len(set(owners + (binding.ue,))) != 4 or
            {ep.netns for ep in owners + (binding.ue,)} != {binding.ue.netns} or
            set(current_endpoints) != set(owners) or
            ran.ran_ue_ngap_id != amf.ran_ue_ngap_id or
            ran.amf_ue_ngap_id != amf.amf_ue_ngap_id or
            amf.subscriber_tag != smf.subscriber_tag or smf.address != session.address or
            session != binding.session or
            any(type(context.context_generation) is not int or context.context_generation < 1
                for context in (ran, amf, smf)) or
            not isinstance(samples, (list, tuple)) or len(samples) != 3):
        return unknown

    bounds = (ran, amf, smf)
    grouped = {}
    try:
        now = timestamp(now)
        for sample in samples:
            kind = type(sample.context)
            if (sample.scope != binding.scope or kind in grouped or
                    sample.context not in bounds or
                    not 0 <= now - timestamp(sample.observed_at) <= 10):
                return unknown
            grouped[kind] = sample
    except (AttributeError, TypeError, ValueError):
        return unknown
    r, a, p = (grouped[type(pin)] for pin in bounds)
    if (r.state not in ('CONNECTED', 'RELEASED', 'INACTIVE', 'IDLE') or
            a.state not in ('REGISTERED', 'DEREGISTERED', 'UNKNOWN') or
            a.cm_state not in ('CONNECTED', 'IDLE', 'UNKNOWN') or
            p.state not in ('ESTABLISHED', 'RELEASED', 'UNKNOWN')):
        return unknown
    return {'rrc': r.state, 'registration': a.state, 'connection': a.cm_state, 'pdu_current': p.state}


def validate_retained_owner(anchor, observed, path, rows, *, checked_since, now):
    """Keep the original wire session immutable and reject later teardown.

    Actual owner sample authentication is performed at the runner call site.
    This does not attest to installed UPF rules or to N4 peer recovery state.
    """
    if (observed != anchor or not isinstance(path, OwnedPath)
            or path.endpoint != anchor.ue or path.session != anchor.session):
        raise ValueError("RETAINED_SESSION_IDENTITY_CHANGED")
    if not (anchor.session.response_at <= checked_since <= path.observed_at <= now
            and now - path.observed_at <= 10):
        raise ValueError("RETAINED_OWNED_PATH_STALE")
    for row in rows:
        kind = row.get("pfcp.msg_type")
        if kind not in {"5", "6", "7", "8", "9", "10", "50", "51", "52", "53", "54", "55"}:
            continue
        if (row.get("ip.src"), row.get("ip.dst")) not in {
            ("10.77.0.1", "10.77.0.2"), ("10.77.0.2", "10.77.0.1")
        }:
            continue
        try:
            at = timestamp(float(row["frame.time_epoch"]))
        except (KeyError, TypeError, ValueError):
            raise ValueError("RETAINED_PFCP_EVIDENCE_INVALID") from None
        if checked_since < at:
            raise ValueError("RETAINED_PFCP_CONTEXT_CHANGED")
    return observed


@dataclass(frozen=True)
class ForwardingWindow:
    scope: str
    session: Session
    start: float
    end: float
    uplink_matches: int
    downlink_matches: int
    complete: bool


def project_connected_path(binding, path, samples, forwarding, *, current_endpoints, now):
    """Corroborate an already admitted path. This never asserts UE NAS state.

    The caller provides freshly verified owner samples and an independently
    accounted packet window. This projection is not the native fault gate.
    """
    unknown = {"path_continuity": "UNKNOWN", "ue_nas": "UNKNOWN"}
    if (not isinstance(path, OwnedPath) or not isinstance(forwarding, ForwardingWindow)
            or path.endpoint != binding.ue or path.session != binding.session
            or forwarding.scope != binding.scope or forwarding.session != binding.session
            or forwarding.complete is not True
            or any(type(count) is not int or count < 1 for count in
                   (forwarding.uplink_matches, forwarding.downlink_matches))):
        return unknown
    try:
        now = timestamp(now)
        start, end, owned_at = map(timestamp, (forwarding.start, forwarding.end, path.observed_at))
    except (TypeError, ValueError):
        return unknown
    if not (binding.session.response_at <= start < end <= now
            and 0 <= now - start <= 10 and start <= owned_at <= now):
        return unknown
    expected = {"rrc": "CONNECTED", "registration": "REGISTERED",
                "connection": "CONNECTED", "pdu_current": "ESTABLISHED"}
    states = project_network_context(binding, path.session, samples,
                                     current_endpoints=current_endpoints, now=now)
    if states != expected or any(timestamp(sample.observed_at) < start for sample in samples):
        return unknown
    return {"path_continuity": "CORROBORATED", "ue_nas": "UNKNOWN"}


def wire_ngap_pair(rows):
    """Read one explicitly paired NGAP UE identity from the single-UE capture."""
    pairs = set()
    for row in rows:
        ran = row.get('ngap.RAN_UE_NGAP_ID')
        amf = row.get('ngap.AMF_UE_NGAP_ID')
        if not ran or not amf:
            continue
        ids = []
        for value, width in ((ran, 32), (amf, 40)):
            fields = value.split(',')
            if any(not re.fullmatch(r'[0-9]{1,13}', field) for field in fields):
                raise ValueError('Malformed NGAP UE identity')
            numbers = {int(field) for field in fields}
            if len(numbers) != 1 or max(numbers) >= 2**width:
                raise ValueError('Ambiguous NGAP UE identity')
            ids.append(numbers.pop())
        pairs.add(tuple(ids))
    if len(pairs) != 1:
        raise ValueError('Missing or conflicting NGAP UE identity pair')
    return pairs.pop()


def reconcile_replacement(previous, candidate, session, samples, retired_samples, *,
                          current_endpoints, now, restart_at, wire_rows):
    """Require authenticated owner retirement receipts and a fresh replacement join.

    Retirement receipts must come from the context owners at removal. A release
    command on the wire, silence, or a new context cannot substitute for them.
    The caller supplies a capture scoped to the current experiment and the
    independently verified replacement UE start boundary.
    """
    blocked = {'previous': 'UNKNOWN', 'replacement': 'UNKNOWN', 'pdu_session': 'UNKNOWN'}
    old = (previous.ran, previous.amf, previous.smf)
    new = (candidate.ran, candidate.amf, candidate.smf)
    retained = previous.smf == candidate.smf and previous.session == session
    try:
        now, restart_at = timestamp(now), timestamp(restart_at)
        if (previous.scope != candidate.scope or
                previous.ue.netns != candidate.ue.netns or
                (previous.ue.pid, previous.ue.start_ticks) ==
                (candidate.ue.pid, candidate.ue.start_ticks) or
                candidate.ue.start_ticks <= previous.ue.start_ticks or
                previous.ue.executable != candidate.ue.executable or
                previous.ran.cell_handle != candidate.ran.cell_handle or
                previous.amf.subscriber_tag != candidate.amf.subscriber_tag or
                previous.smf.psi != candidate.smf.psi or
                not previous.session.response_at < restart_at <= now or
                not retained and not restart_at < session.response_at <= now or
                previous.smf.endpoint != candidate.smf.endpoint or
                (not retained and previous.smf.context_generation == candidate.smf.context_generation) or
                any(a.endpoint != b.endpoint or
                    a.context_generation == b.context_generation for a, b in zip(old[:2], new[:2]))):
            return blocked
        states = project_network_context(candidate, session, samples,
                                         current_endpoints=current_endpoints, now=now)
        if states != {'rrc': 'CONNECTED', 'registration': 'REGISTERED',
                      'connection': 'CONNECTED', 'pdu_current': 'ESTABLISHED'}:
            return blocked
        if any(sample.observed_at <= max(restart_at, session.response_at) for sample in samples):
            return blocked
        if not retained and not verify_pfcp_owner(session, candidate.smf, wire_rows, now=now):
            return blocked
        # Procedure 14 is Initial Context Setup. Reject competing pairs in the
        # fresh setup rows, while preserving release rows as separate evidence.
        setup_rows = [row for row in wire_rows if row.get('ngap.procedureCode') == '14'
                      and restart_at < timestamp(float(row['frame.time_epoch'])) <= now]
        requests = [row for row in setup_rows if row.get('ngap.initiatingMessage_element') == '1']
        responses = [row for row in setup_rows if row.get('ngap.successfulOutcome_element') == '1']
        expected = (candidate.ran.ran_ue_ngap_id, candidate.ran.amf_ue_ngap_id)
        if (wire_ngap_pair(setup_rows) != expected or wire_ngap_pair(requests) != expected or
                wire_ngap_pair(responses) != expected or
                min(float(row['frame.time_epoch']) for row in requests) >=
                min(float(row['frame.time_epoch']) for row in responses)):
            return blocked
        receipts = {}
        for receipt in retired_samples:
            if (receipt.scope != previous.scope or receipt.context not in old or
                    receipt.context in receipts or
                    not previous.session.response_at < timestamp(receipt.observed_at) <= now or
                    receipt.state not in ('ACTIVE', 'RETIRING', 'RETIRED') or
                    (receipt.state != 'RETIRED' and now - receipt.observed_at > 10)):
                return blocked
            receipts[receipt.context] = receipt.state
    except (AttributeError, KeyError, TypeError, ValueError):
        return blocked
    ngap_states = {receipts.get(context) for context in old[:2]}
    if 'ACTIVE' in ngap_states:
        old_state = 'ACTIVE'
    elif 'RETIRING' in ngap_states:
        old_state = 'RETIRING'
    elif ngap_states == {'RETIRED'}:
        old_state = 'RETIRED'
    else:
        old_state = 'UNKNOWN'

    session_state = receipts.get(previous.smf)
    if retained and session_state in ('RETIRING', 'RETIRED'):
        return blocked
    if retained:
        pdu_state = 'RETAINED'
    elif session_state == 'RETIRED':
        pdu_state = 'RE_ESTABLISHED'
    else:
        pdu_state = 'UNKNOWN'
    # A retained SMF owner pin establishes session continuity at the SMF.
    # Admission still needs an independent join to the replacement UE path.
    admitted = old_state == 'RETIRED' and pdu_state == 'RE_ESTABLISHED'
    return {'previous': old_state,
            'replacement': 'ACTIVE' if admitted else 'REPLACEMENT_CANDIDATE',
            'pdu_session': pdu_state}


def verify_pfcp_owner(session, owner, rows, *, now):
    """Check the SMF and UPF SEIDs against the UE's accepted wire transaction."""
    if owner.address != session.address:
        return False
    try:
        if _fresh_pfcp(rows, session.address, now) != (session.pfcp_sequence, session.response_at):
            return False

        def seids(kind, direction):
            matching = [row for row in rows
                        if row.get('pfcp.msg_type') == kind
                        and (row.get('ip.src'), row.get('ip.dst')) == direction
                        and row.get('pfcp.seqno') == str(session.pfcp_sequence)
                        and 0 <= session.response_at - float(row['frame.time_epoch']) <= 5]
            row, = matching
            fields = row['pfcp.seid'].split(',')
            if len(fields) != 2 or any(not re.fullmatch(r'0x[0-9a-fA-F]{1,16}', v) for v in fields):
                return None
            return tuple(int(value, 16) for value in fields)

        return (owner.smf_seid > 0 and owner.upf_seid > 0
                and seids('50', ('10.77.0.1', '10.77.0.2')) == (0, owner.smf_seid)
                and seids('51', ('10.77.0.2', '10.77.0.1')) ==
                (owner.smf_seid, owner.upf_seid))
    except (KeyError, TypeError, ValueError):
        return False
