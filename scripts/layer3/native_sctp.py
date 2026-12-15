"""Read-only transport observations for the isolated native C-RAN fixture."""
from dataclasses import dataclass
import ipaddress
import os
from pathlib import Path
import re
import time


@dataclass(frozen=True)
class Endpoint:
    pid: int
    start_ticks: int
    executable: Path
    netns: str

    @classmethod
    def pin(cls, pid, executable, *, host_netns):
        executable = Path(executable).resolve(strict=True)
        root = Path('/proc') / str(pid)
        netns = os.readlink(root / 'ns/net')
        if netns == host_netns or netns != os.readlink('/proc/self/ns/net'):
            raise ValueError('Endpoint is outside the disposable observer namespace')
        if (root / 'exe').resolve(strict=True) != executable:
            raise ValueError('Unexpected endpoint executable')
        return cls(pid, _start_ticks(root), executable, netns)

    def sockets(self):
        root = Path('/proc') / str(self.pid)
        if (os.readlink(root / 'ns/net') != self.netns or
                (root / 'exe').resolve(strict=True) != self.executable or
                _start_ticks(root) != self.start_ticks):
            raise ValueError('Endpoint generation changed')
        inodes = set()
        for fd in (root / 'fd').iterdir():
            try:
                target = os.readlink(fd)
            except FileNotFoundError:
                continue
            match = re.fullmatch(r'socket:\[([0-9]+)\]', target)
            if match:
                inodes.add(int(match[1]))
        return inodes


def _start_ticks(root):
    fields = (root / 'stat').read_text().rsplit(')', 1)[1].split()
    return int(fields[19])


def _rows(text):
    lines = text.splitlines()
    if not lines or len(lines) > 257 or lines[0].split()[6:14] != [
        'ASSOC-ID', 'TX_QUEUE', 'RX_QUEUE', 'UID', 'INODE', 'LPORT', 'RPORT', 'LADDRS',
    ]:
        raise ValueError('Unexpected SCTP association table')
    for line in lines[1:]:
        fields = line.split()
        divider = fields.index('<->', 13)
        remote_end = len(fields) - 11  # columns HBINT through rcvbuf
        if not 13 < divider < remote_end - 1:
            raise ValueError('Incomplete SCTP association record')
        local = {str(ipaddress.ip_address(value.lstrip('*'))) for value in fields[13:divider]}
        remote = {str(ipaddress.ip_address(value.lstrip('*'))) for value in fields[divider + 1:remote_end]}
        yield (int(fields[10]), int(fields[4]), int(fields[11]), int(fields[12]), local, remote, int(fields[6]))


def _established_pair(rows, left_sockets, right_sockets, left_ip, right_ip, service_port):
    """Require one reciprocal, independently owned association at each endpoint."""
    if left_sockets & right_sockets:
        return None
    left = [r for r in rows if r[0] in left_sockets and r[3] == service_port
            and r[4] == {left_ip} and r[5] == {right_ip}]
    right = [r for r in rows if r[0] in right_sockets and r[2] == service_port
             and r[4] == {right_ip} and r[5] == {left_ip}]
    if len(left) != 1 or len(right) != 1 or left[0][2] != right[0][3]:
        return None
    # Linux internal association state, distinct from the socket state column.
    if left[0][1] == right[0][1] == 3:
        return left[0], right[0]
    return None


def transport_state(text, left_sockets, right_sockets, left_ip, right_ip, service_port):
    pair = _established_pair(list(_rows(text)), left_sockets, right_sockets, left_ip, right_ip, service_port)
    return 'UP' if pair else 'UNKNOWN'


def collect(left, right, left_ip, right_ip, service_port, *, clock=time.time):
    """Sample the kernel table between two matching process/socket snapshots."""
    if left.pid == right.pid or left.netns != right.netns or left.netns != os.readlink('/proc/self/ns/net'):
        raise ValueError('Invalid endpoint namespace binding')
    start = clock()
    before = left.sockets(), right.sockets()
    with Path('/proc/net/sctp/assocs').open() as stream:
        text = stream.read(65537)
    if len(text) > 65536:
        raise ValueError('SCTP association table exceeds limit')
    after = left.sockets(), right.sockets()
    end = clock()
    pair = None
    inventory = 'UNVERIFIED'
    if 0 <= end - start <= 1 and before == after and not before[0] & before[1]:
        rows = list(_rows(text))
        pair = _established_pair(rows, *before, left_ip, right_ip, service_port)
        # Search both directions, including multihomed rows and rows that
        # could not be attributed to either pinned process. A conflicting
        # row must never look like an empty peer inventory.
        matching = [row for row in rows if
                    (row[3] == service_port and left_ip in row[4] and right_ip in row[5]) or
                    (row[2] == service_port and right_ip in row[4] and left_ip in row[5])]
        inventory = 'ESTABLISHED_PAIR' if pair else 'PRESENT' if matching else 'EMPTY'
    return {'transport': 'UP' if pair else 'UNKNOWN',
            'peer_inventory': inventory,
            'endpoint_associations': [
                {'pid': endpoint.pid, 'start_ticks': endpoint.start_ticks,
                 'netns': endpoint.netns, 'socket_inode': row[0],
                 'local_port': row[2], 'peer_port': row[3], 'association_id': row[6]}
                for endpoint, row in zip((left, right), pair or ())
            ], 'application': 'UNKNOWN', 'observed_at': start,
            'source': 'linux-sctp-assocs', 'provenance': 'NATIVE_KERNEL'}
