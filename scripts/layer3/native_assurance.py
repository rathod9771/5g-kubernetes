"""Evidence projection for the disposable native single-UE C-RAN fixtures."""
from dataclasses import dataclass
import hashlib
import ipaddress
import json
import os
import stat
from pathlib import Path

from scripts.assurance.model import identity, timestamp


MAX_CAPTURE_BYTES = 16 * 1024 * 1024
MAX_ROWS = 8192
PROFILES = {'cran-srsran': 2152, 'cran-oai': 38472}


@dataclass(frozen=True)
class NativeScope:
    architecture: str
    run: str
    cell: str
    ue: str
    ue_address: str

    def __post_init__(self):
        if self.architecture not in PROFILES:
            raise ValueError('Unqualified native topology')
        for label in (self.run, self.cell, self.ue):
            if not isinstance(label, str):
                raise ValueError('Missing native identity')
            identity(label)
        address = ipaddress.IPv4Address(self.ue_address)
        if address not in ipaddress.IPv4Network('10.45.0.0/24') or address.packed[-1] in (0, 1, 255):
            raise ValueError('UE address is outside the disposable subscriber pool')


def _values(row, field):
    return row.get(field, '').split(',')


def _has(row, field, match):
    return match in _values(row, field)


def _classify(row, scope):
    src, *inner_src = _values(row, 'ip.src')
    dst, *inner_dst = _values(row, 'ip.dst')
    pair = (src, dst)
    for protocol, client, server, code in (
        ('ngap', '127.0.0.3', '127.0.0.5', '21'),
        ('f1ap', '127.0.0.4', '127.0.0.3', '1'),
    ):
        if _has(row, protocol + '.procedureCode', code):
            elements = ('initiatingMessage', 'successfulOutcome', 'unsuccessfulOutcome')
            if sum(_has(row, protocol + '.' + element + '_element', '1') for element in elements) > 1:
                raise ValueError('Conflicting setup outcomes')
            for element, direction, result in (
                ('initiatingMessage', (client, server), 'REQUEST'),
                ('successfulOutcome', (server, client), 'ACCEPTED'),
                ('unsuccessfulOutcome', (server, client), 'REJECTED'),
            ):
                if _has(row, protocol + '.' + element + '_element', '1'):
                    if pair != direction:
                        raise ValueError('Setup endpoint mismatch')
                    yield protocol + '_setup', result
    f1_direction = {('127.0.0.4', '127.0.0.3'), ('127.0.0.3', '127.0.0.4')}
    ng_direction = {('127.0.0.3', '127.0.0.5'), ('127.0.0.5', '127.0.0.3')}
    if pair in f1_direction:
        if _has(row, 'nr-rrc.rrcSetup_element', '1') and src == '127.0.0.3':
            yield 'rrc_setup', 'OBSERVED'
        if _has(row, 'nr-rrc.rrcSetupComplete_element', '1') and src == '127.0.0.4':
            yield 'rrc_setup_complete', 'OBSERVED'
    if pair in ng_direction:
        nas_events = {'0x41': 'registration_request', '0x44': 'registration_reject',
                      '0x56': 'authentication_request', '0x57': 'authentication_response',
                      '0x5d': 'security_mode_command'}
        for code, event in nas_events.items():
            sender = '127.0.0.3' if code in ('0x41', '0x57') else '127.0.0.5'
            if src == sender and _has(row, 'nas-5gs.mm.message_type', code):
                yield 'nas_' + event, 'OBSERVED'
    upf_pair = ('10.77.0.1', '10.77.0.2')
    if pair == upf_pair and _has(row, 'pfcp.msg_type', '50') and _has(row, 'pfcp.ue_ip_addr_ipv4', scope.ue_address):
        yield 'pfcp_establishment', 'REQUEST'
    if pair == upf_pair[::-1] and _has(row, 'pfcp.msg_type', '51'):
        causes = _values(row, 'pfcp.cause')
        if causes == ['1']:
            yield 'pfcp_establishment', 'ACCEPTED'
        elif len(causes) == 1 and causes[0].isdigit() and 64 <= int(causes[0]) <= 255:
            yield 'pfcp_establishment', 'REJECTED'
    if _has(row, 'gtp.message', '0xff'):
        port = str(PROFILES[scope.architecture])
        if pair in f1_direction and all(_has(row, 'udp.' + p, port) for p in ('srcport', 'dstport')):
            yield 'f1u_gpdu', 'OBSERVED'
        if pair in (upf_pair, upf_pair[::-1]) and _has(row, 'udp.dstport', '2152'):
            if scope.ue_address in inner_src + inner_dst:
                yield 'ngu_gpdu', 'OBSERVED'


def project_capture(rows, scope, *, received_at, historical=False, max_age=10):
    """Project rows from the trusted private decoder. Historic provenance is explicit.

    Packet observations express individual exchanges and retain UNKNOWN for
    current state. A PFCP response has peer attribution only unless a separate
    transaction collector proves the request/response and subscriber binding.
    """
    if not isinstance(rows, list) or len(rows) > MAX_ROWS:
        raise ValueError('Invalid capture size')
    now = timestamp(received_at)
    if type(max_age) not in (int, float) or not 0 < max_age <= 120:
        raise ValueError('Invalid freshness limit')
    previous = None
    seen = set()
    observations = []
    for row in rows:
        if (not isinstance(row, dict) or len(row) > 64 or
                any(not isinstance(k, str) or not isinstance(v, str) or len(v) > 1024 for k, v in row.items())):
            raise ValueError('Malformed decoder row')
        at = timestamp(row_time(row))
        if at > now or (previous is not None and at < previous):
            raise ValueError('Invalid decoder timestamp order')
        if not historical and now - at > max_age:
            raise ValueError('Stale decoder observation')
        previous = at
        for event, result in _classify(row, scope):
            source = _values(row, 'ip.src')[0]
            destination = _values(row, 'ip.dst')[0]
            key = (row.get('frame.number'), at, source, destination, event, result)
            if key in seen:
                if historical:
                    continue
                raise ValueError('Repeated decoder observation')
            seen.add(key)
            observations.append({
                'architecture': scope.architecture, 'run': scope.run, 'cell': scope.cell,
                'ue': scope.ue if event == 'ngu_gpdu' or (event, result) == ('pfcp_establishment', 'REQUEST') else None,
                'source': source, 'destination': destination, 'event': event,
                'result': result, 'observed_at': at,
                'provenance': 'HISTORICAL' if historical else 'NATIVE_CAPTURE',
            })
    return {'observations': observations, 'last_packet_at': previous, 'current_state': {
        'f1_association': None, 'ngap_association': None, 'rrc_established': None,
        'ue_registered': None, 'pdu_established': None, 'user_plane_measured': None,
    }}


def row_time(row):
    try:
        return float(row['frame.time_epoch'])
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError('Missing or invalid capture timestamp') from exc


def replay_receipt(path, expected_sha256, scope, *, received_at, phase='first_phase'):
    """Read a retained capture against its independently supplied manifest pin."""
    if phase not in ('first_phase', 'restored'):
        raise ValueError('Unknown receipt phase')
    fd = os.open(Path(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError('Receipt must be a regular file')
        data = stream.read(MAX_CAPTURE_BYTES + 1)
    if len(data) > MAX_CAPTURE_BYTES or hashlib.sha256(data).hexdigest() != expected_sha256:
        raise ValueError('Receipt integrity check failed')
    receipt = json.loads(data)
    source = receipt['first_phase'] if phase == 'first_phase' else receipt
    rows = source['decoded_protocol_metadata']
    if not isinstance(rows, list) or len(rows) > MAX_ROWS:
        raise ValueError('Invalid capture size')
    # The retained multi-interface decoder can deliver packets out of order.
    # Canonicalization is limited to immutable, manifest-pinned historical data.
    return project_capture(sorted(rows, key=row_time), scope, received_at=received_at, historical=True)


class NativeCaptureCursor:
    """Consume new rows from one private decoder stream for a single run.

    The owner must supply rows directly from the decoder started in the
    disposable harness. This cursor is deliberately separate from live alarm
    admission and accepts no topology or provenance claims from packet rows.
    """

    def __init__(self, scope, *, started_at):
        self.scope = scope
        self.last_packet_at = timestamp(started_at)
        self.last_frame = 0

    def consume(self, rows, *, received_at):
        result = project_capture(rows, self.scope, received_at=received_at)
        if rows:
            frame = self.last_frame
            for row in rows:
                raw = row.get('frame.number', '')
                if not raw.isascii() or not raw.isdecimal() or len(raw) > 12 or int(raw) <= frame:
                    raise ValueError('Missing or replayed decoder frame number')
                frame = int(raw)
            if row_time(rows[0]) < self.last_packet_at:
                raise ValueError('Decoder stream timestamp regression')
            self.last_frame = frame
            self.last_packet_at = result['last_packet_at']
        return result
