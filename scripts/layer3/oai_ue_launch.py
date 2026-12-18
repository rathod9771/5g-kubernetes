"""Common, offline launch contract for the pinned OAI n78 ZeroMQ candidate.

Builds an argument list only. No deployment, process launch or credentials.
Artifact identity and radio initialization are not end-to-end qualification.
"""
from pathlib import Path
import hashlib

SOURCE_REVISION = '31eb466a7d598a7f0a8850b0a7405dca16290b9a'
AMD64_MANIFEST = 'sha256:e73afcc46ceb92d0ebbca0edfb35eb82f908c10faefe7bf6ad7150c5fbf6a321'
CAPABILITY_SHA256 = '52eafbab2f06a189da89d9f6ad7773c44053ff653c9ce38a7e75004868384843'
DROP_RT_CAPABILITY = ['setpriv', '--bounding-set=-sys_nice', '--inh-caps=-sys_nice',
                      '--ambient-caps=-sys_nice', '--no-new-privs']


def verify_file(path, sha256):
    path = Path(path)
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 100 * 1024 * 1024:
        raise ValueError('Unsafe UE artifact')
    if hashlib.sha256(path.read_bytes()).hexdigest() != sha256:
        raise ValueError('UE artifact identity mismatch')
    return path


def command(executable, private_config, du, *, shared_namespace, ssb_subcarrier, capability_file):
    """SSB location must be independently derived, never guessed by this helper."""
    cell = du.get('cell_cfg', {})
    rf = du.get('ru_sdr', {})
    if not shared_namespace:
        raise ValueError('Loopback radio peers must share a verified network namespace')
    if (cell.get('band'), cell.get('common_scs'), cell.get('channel_bandwidth_MHz'),
            cell.get('dl_arfcn')) != (78, 30, 20, 632628):
        raise ValueError('Radio configuration outside the reviewed n78 candidate')
    if rf.get('device_driver') != 'zmq' or rf.get('srate') != 23.04:
        raise ValueError('Unverified sample transport or rate')
    if rf.get('device_args') != 'tx_port=tcp://127.0.0.1:2000,rx_port=tcp://127.0.0.1:2001':
        raise ValueError('Unverified radio endpoint mapping')
    # 51 PRBs * 12 subcarriers, minus the 240-subcarrier SSB width.
    if type(ssb_subcarrier) is not int or not 0 <= ssb_subcarrier <= 372:
        raise ValueError('SSB location outside the candidate grid')
    verify_file(capability_file, CAPABILITY_SHA256)
    return DROP_RT_CAPABILITY + [str(executable), '-O', str(private_config),
        '--uecap_file', str(capability_file), '-r', '51', '--numerology', '1', '--band', '78', '-C', '3489420000',
        '--ssb', str(ssb_subcarrier), '-E', '--thread-pool', '-1', '--device.name', 'oai_zmqdevif',
        '--zmq.[0].tx_channels', 'tcp://127.0.0.1:2001',
        '--zmq.[0].rx_channels', 'tcp://127.0.0.1:2000']


def environment(runtime_directory, compatibility_directory):
    """Do not inherit secrets, proxies, preloads or arbitrary compiler settings."""
    return {'PATH': '/usr/sbin:/usr/bin:/bin', 'LANG': 'C',
            'HOME': str(runtime_directory), 'MALLOC_ARENA_MAX': '2',
            'LD_LIBRARY_PATH': str(runtime_directory) + ':' + str(compatibility_directory)}


def rfsim_command(executable, private_config, du_config, *, peer, capability_file):
    """Pinned OAI CU/DU/UE RFSIM contract; returns argv, never starts a UE."""
    import ipaddress
    from oai_validation_radio import metadata
    radio = metadata(du_config)
    address = ipaddress.ip_address(peer)
    if address.version != 4 or not address.is_private or address.is_unspecified or address.is_multicast:
        raise ValueError('RFSIM peer requires a reviewed private address')
    verify_file(capability_file, CAPABILITY_SHA256)
    return DROP_RT_CAPABILITY + [str(executable), '-O', str(private_config),
        '--uecap_file', str(capability_file), '--rfsim', '-r', str(radio['prbs']),
        '--numerology', '1', '--band', '78', '-C', str(radio['center_hz']),
        '--ssb', str(radio['ssb_start_subcarrier']), '--thread-pool', 'N',
        '--rfsimulator.serveraddr', str(address)]
