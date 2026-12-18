"""Read verified endpoint messages from a disposable inherited socket pair."""
import socket
import struct
import time

from scripts.layer3.native_application import Snapshot, verify
from scripts.layer3.native_sctp import Endpoint


class StateChannel:
    def __init__(self, receiver, source, *, revision, peer, connection, host_netns):
        if receiver.family != socket.AF_UNIX or receiver.type != socket.SOCK_DGRAM:
            raise ValueError('Expected private Unix datagram receiver')
        receiver.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        self.receiver = receiver
        self.source = source
        self.revision = revision
        self.peer = peer
        self.connection = connection
        self.host_netns = host_netns
        self.sequence = 0
        self.outcome = 'MISSING'
        self.sequence_rejections = 0

    def receive(self, *, clock=time.time):
        self.outcome = 'MISSING'
        size = struct.calcsize('3i')
        try:
            data, ancillary, flags, _ = self.receiver.recvmsg(
                256, socket.CMSG_SPACE(size), socket.MSG_DONTWAIT)
        except BlockingIOError:
            return None
        self.outcome = 'IDENTITY_MISMATCH'
        if flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
            return None
        credentials = [struct.unpack('3i', value) for level, kind, value in ancillary
                       if level == socket.SOL_SOCKET and kind == socket.SCM_CREDENTIALS
                       and len(value) == size]
        endpoint = self.source.endpoint
        if len(credentials) != 1 or credentials[0][0] != endpoint.pid:
            return None
        try:
            version, revision, role, peer, connection, state, seconds, nanos, sequence = data.decode('ascii').split()
            if (version, revision, role, peer, connection) != (
                    self.source.schema, self.revision, self.source.role, str(self.peer), str(self.connection)):
                return None
            if any(not value.isdecimal() or len(value) > 20 for value in (seconds, nanos, sequence)):
                return None
            serial, fraction = int(sequence), int(nanos)
            if fraction >= 10**9:
                return None
            observed = int(seconds) + fraction / 10**9
        except ValueError:
            return None
        try:
            current = Endpoint.pin(endpoint.pid, endpoint.executable, host_netns=self.host_netns)
        except (OSError, ValueError):
            self.outcome = 'GENERATION_MISMATCH'
            return None
        if current != endpoint:
            self.outcome = 'GENERATION_MISMATCH'
            return None
        if not self.sequence < serial <= 2**64 - 1:
            self.outcome = 'SEQUENCE_REJECTED'
            self.sequence_rejections += 1
            return None
        now = clock()
        if not 0 <= now - observed <= 10:
            self.outcome = 'STALE'
            return None
        sample = Snapshot(role, current.pid, current.start_ticks, current.netns, version,
                          self.source.scope, self.source.association, observed, state)
        if verify(self.source, sample, current, now=now) == 'UNKNOWN':
            return None
        self.sequence = serial
        self.outcome = 'PRESENT'
        return sample


def amf_connection_matches(connection, transport, endpoint, *, now):
    """Check the low 32 bits of the AMF wire handle against fresh kernel evidence."""
    from scripts.assurance.model import timestamp

    if (type(connection) is not int or not 0 < connection < 2**64 or
            transport.get('source') != 'linux-sctp-assocs' or
            transport.get('provenance') != 'NATIVE_KERNEL' or
            transport.get('transport') != 'UP'):
        return False
    try:
        if not 0 <= timestamp(now) - timestamp(transport.get('observed_at')) <= 10:
            return False
    except (TypeError, ValueError):
        return False
    rows = transport.get('endpoint_associations')
    if not isinstance(rows, list) or len(rows) != 2 or not all(isinstance(row, dict) for row in rows):
        return False
    matches = [row for row in rows if (row.get('pid'), row.get('start_ticks'), row.get('netns')) ==
               (endpoint.pid, endpoint.start_ticks, endpoint.netns)]
    return len(matches) == 1 and matches[0].get('association_id') == connection & 0xffffffff


def receive_retirement(context, scope, channels, pending, *, clock=time.time, outcomes=None):
    """Read a retirement receipt for a previously authenticated owner pin.

    Each input channel is pinned before reading. Partial tuples remain unknown.
    NGAP removal requires both identifiers from the same owner generation.
    """
    from scripts.layer3.native_ue_observer import ContextSample, CoreUe, PduContext, RanUe

    serial = context.context_generation
    if isinstance(context, RanUe):
        prefix = 'cu'
        revision = 'srsran-11c9bbabb69873752500d676f55e0034f6caa5c5'
    elif isinstance(context, CoreUe):
        prefix = 'amf'
        revision = 'open5gs-v2.7.2'
    elif isinstance(context, PduContext):
        prefix = None
        revision = 'open5gs-v2.7.2'
    else:
        return None
    expected = ({f'{prefix}-ue-ran-id': (serial, context.ran_ue_ngap_id),
                 f'{prefix}-ue-amf-id': (serial, context.amf_ue_ngap_id)} if prefix else
                {'smf-pdu-state': (context.subscriber_tag, serial)})
    if set(channels) != set(expected):
        return None
    for role, (peer, connection) in expected.items():
        channel = channels[role]
        if (channel.source.role, channel.source.endpoint, channel.source.scope,
                channel.revision, channel.peer, channel.connection) != (
                role, context.endpoint, scope, revision, peer, connection):
            return None
    now = clock()
    for role, channel in channels.items():
        for _ in range(32):
            sample = channel.receive(clock=lambda: now)
            if channel.outcome == 'MISSING':
                break
            if outcomes is not None:
                outcomes[role] = channel.outcome
            if sample is None:
                continue
            pending.pop(channel, None)
            if sample.state == 'RETIRED':
                pending[channel] = sample.observed_at
                # Leave subsequent events for the next poll so a duplicate
                # complete receipt still reaches the existing verifier.
                break
            if outcomes is not None and sample.state in ('BOUND', 'ESTABLISHED'):
                outcomes[role] = 'OWNER_CONTEXT_RETAINED'
    times = [pending.get(channel, float('-inf')) for channel in channels.values()]
    if any(not 0 <= now - at <= 10 for at in times):
        return None
    if max(times) - min(times) > 1:
        return None
    try:
        if any(Endpoint.pin(context.endpoint.pid, context.endpoint.executable,
                            host_netns=channel.host_netns) != context.endpoint
               for channel in channels.values()):
            return None
    except (OSError, ValueError):
        return None
    for channel in channels.values():
        pending.pop(channel)
    return ContextSample(scope, context, max(times), 'RETIRED')


class ReplacementReceipts:
    """Collect old-context receipts while the disposable radio path restarts."""

    def __init__(self, previous, channels):
        self.previous = previous
        self.channels = channels
        self.pending = {}
        self.receipts = {}
        self.failed = False
        self.outcomes = {}

    def poll(self, *, clock=time.time):
        for context in (self.previous.ran, self.previous.amf, self.previous.smf):
            try:
                receipt = receive_retirement(context, self.previous.scope,
                                             self.channels.get(context, {}), self.pending, clock=clock,
                                             outcomes=self.outcomes.setdefault(context, {}))
            except OSError:
                self.failed = True
                self.outcomes.setdefault(context, {})['receiver'] = 'CHANNEL_ERROR'
                self.pending.clear()
                return
            if receipt is not None:
                # Keep repeated terminal observations so reconciliation rejects
                # contradictory generations or duplicate retirement reports.
                self.receipts.setdefault(context, []).append(receipt)

    def diagnostics(self):
        """Sanitized receipt delivery evidence pinned to the original owners."""
        from dataclasses import asdict

        result = {}
        for owner in ('ran', 'amf', 'smf'):
            context = getattr(self.previous, owner)
            identity = asdict(context)
            identity.pop('subscriber_tag', None)
            identity['endpoint']['executable'] = str(context.endpoint.executable)
            receipts = self.receipts.get(context, [])
            channels = self.channels.get(context, {})
            outcomes = self.outcomes.get(context, {})
            result[owner] = {
                'scope': self.previous.scope, 'identity': identity,
                'receipt_count': len(receipts),
                'receipt_timestamps': [receipt.observed_at for receipt in receipts],
                'channels': {role: outcomes.get(role, 'MISSING') for role in sorted(set(channels) | set(outcomes))},
                'sequence_rejections': {role: channel.sequence_rejections for role, channel in channels.items()},
            }
        return result

    def reconcile(self, candidate, session, samples, **pins):
        from scripts.layer3.native_ue_observer import reconcile_replacement

        if self.failed:
            return {'previous': 'UNKNOWN', 'replacement': 'UNKNOWN', 'pdu_session': 'UNKNOWN'}
        receipts = [receipt for batch in self.receipts.values() for receipt in batch]
        return reconcile_replacement(self.previous, candidate, session, samples, receipts, **pins)
