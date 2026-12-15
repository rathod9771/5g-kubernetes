"""Offline-only settings for a disposable, no-route srsRAN/OAI experiment.

Never apply these loopback addresses or small pools to a shared deployment.
No processes, network requests, subscriber records, or deployment operations.
"""
from copy import deepcopy

ARCHITECTURES = ('cran', 'cloudran', 'vcran', 'fran')


def prepare(cu, du, *, architecture, available_cpu_ids):
    if architecture not in ARCHITECTURES:
        raise ValueError('Unknown architecture')
    if len(set(available_cpu_ids)) < 4:
        # Pinned 25.04 worker_manager.cpp enforces a four-worker minimum;
        # PDCP sizes its crypto-engine pool using the allowed CPU count.
        raise ValueError('Pinned native worker/PDCP implementation needs four visible CPUs')
    cell = du.get('cell_cfg', {})
    if (cell.get('band'), cell.get('common_scs'), cell.get('channel_bandwidth_MHz'),
            cell.get('dl_arfcn')) != (78, 30, 20, 632628):
        raise ValueError('Unreviewed radio configuration')
    cu, du = deepcopy(cu), deepcopy(du)
    cu['cu_cp']['amf'].update(addr='127.0.0.5', bind_addr='127.0.0.3')
    cu['cu_cp']['f1ap']['bind_addr'] = '127.0.0.3'
    cu['cu_up']['f1u']['socket'] = [{'bind_addr': '127.0.0.3'}]
    cu['cu_up']['ngu']['socket'] = [{'bind_addr': '127.0.0.6'}]
    du['f1ap'].update(cu_cp_addr='127.0.0.3', bind_addr='127.0.0.4')
    du['f1u']['socket'] = [{'bind_addr': '127.0.0.4'}]
    du['cell_cfg']['csi'] = {'csi_rs_enabled': False}
    du['cell_cfg']['pucch'] = {'pucch_set1_format': 2, 'f2_or_f3_or_f4_nof_cell_res_csi': 0}
    for config in (cu, du):
        config['buffer_pool'] = {'nof_segments': 16384, 'segment_size': 2048}
        config['log'] = {'filename': 'stdout', 'all_level': 'info'}
    return cu, du


def core_capacity():
    # AMF SBI reserves SELF, NRF and SCP NF slots before discoveries.
    return {'max': {'ue': 16, 'peer': 16}}


def ssb_start(*, center_hz, ssb_center_hz, prbs, scs_hz):
    if (center_hz, ssb_center_hz, prbs, scs_hz) != (3489420000, 3483840000, 51, 30000):
        raise ValueError('SSB must be independently verified for this native cell')
    point_a = center_hz - prbs * 12 * scs_hz // 2
    start = ssb_center_hz - 120 * scs_hz
    if (start - point_a) % scs_hz:
        raise ValueError('SSB not aligned to grid')
    return (start - point_a) // scs_hz
