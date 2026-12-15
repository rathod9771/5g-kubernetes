"""Offline radio compatibility checks and proposed srsUE FDD correction.

No workload creation, subscriber input, binary execution or network access.
The correction is a candidate configuration, not proof of interoperability.
"""
import copy
import ipaddress
from urllib.parse import urlsplit


def srsue_blockers(du, same_network_namespace=False):
    """Apply documented srsUE SA restrictions; unknown transport stays blocked."""
    cell = du.get('cell_cfg', {})
    blockers = []
    if cell.get('common_scs') != 15:
        blockers.append('SRSUE_REQUIRES_15KHZ_SCS')
    # This experiment has a reviewed band-3 reference, not a generic band table.
    if cell.get('band') != 3:
        blockers.append('NO_REVIEWED_FDD_BAND_REFERENCE')
    if cell.get('channel_bandwidth_MHz') not in (5, 10, 15, 20):
        blockers.append('SRSUE_BANDWIDTH_UNSUPPORTED')
    radio = du.get('ru_sdr', {})
    if radio.get('device_driver') != 'zmq':
        blockers.append('NO_REVIEWED_RADIO_TRANSPORT')
    args = {}
    for token in radio.get('device_args', '').split(','):
        key, sep, value = token.partition('=')
        if sep:
            if key in args:
                blockers.append('DUPLICATE_RADIO_ARGUMENT')
            args[key] = value
    for key in ('tx_port', 'rx_port'):
        try:
            endpoint = urlsplit(args[key])
            if endpoint.scheme != 'tcp' or not endpoint.port:
                raise ValueError()
            loopback = ipaddress.ip_address(endpoint.hostname).is_loopback
            if loopback and not same_network_namespace:
                blockers.append('LOOPBACK_REQUIRES_SHARED_DU_UE_NAMESPACE')
        except (KeyError, ValueError, TypeError):
            blockers.append('UNVERIFIED_ZMQ_ENDPOINT')
    return sorted(set(blockers))


def proposed_fdd_du(du, reference):
    """Keep F1/PLMN/slice identity; use pinned upstream srsUE radio settings.

    A caller must verify reference provenance. No change is applied to a chart.
    """
    cell = reference.get('cell_cfg', {})
    if (cell.get('band'), cell.get('common_scs'), cell.get('dl_arfcn'),
            cell.get('channel_bandwidth_MHz')) != (3, 15, 368500, 20):
        raise ValueError('Unexpected srsUE reference configuration')
    required = ('pdcch', 'prach', 'pdsch', 'pusch')
    if any(not isinstance(cell.get(k), dict) or not cell[k] for k in required):
        raise ValueError('Incomplete srsUE scheduling reference')
    if not {'plmn', 'tac'} <= du.get('cell_cfg', {}).keys():
        raise ValueError('Missing experiment network identity')
    result = copy.deepcopy(du)
    for key in ('band', 'common_scs', 'dl_arfcn', 'channel_bandwidth_MHz', *required):
        result['cell_cfg'][key] = copy.deepcopy(cell[key])
    return result
