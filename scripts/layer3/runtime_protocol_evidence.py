"""Offline admission of sanitized native protocol experiment receipts.

These are disposable protocol fixtures, not deployment/availability certification.
No process execution, network access, journal writes or recovery operations.
"""
from collections import Counter
import re
import ipaddress


def verify_interfaces(evidence):
    """Reject local-IP shortcuts; UPF gateway must not belong to the UE namespace."""
    rows=evidence.get('parent',[])
    names={r.get('ifname') for r in rows}
    if names != {'lo','l3-core','oaitun_ue1'}:
        return False
    addresses={r['ifname']:{a.get('local') for a in r.get('addr_info',[])} for r in rows}
    expected=evidence.get('expected_ue_address','10.45.0.2')
    try:
        ip=ipaddress.ip_address(expected)
        if ip not in ipaddress.ip_network('10.45.0.0/24') or expected in ('10.45.0.0','10.45.0.1','10.45.0.255'):
            return False
    except ValueError:
        return False
    if expected != '10.45.0.2' and expected not in evidence.get('pfcp_allocations',[]):
        return False
    if '10.77.0.1' not in addresses['l3-core'] or expected not in addresses['oaitun_ue1']:
        return False
    if any('10.45.0.1' in values for values in addresses.values()):
        return False
    return bool(re.fullmatch(r'net:\[[0-9]+\]',evidence.get('upf_namespace','')))


def assess(result, *, user_plane_interface_verified=False):
    rows = result.get('decoded_protocol_metadata', [])
    logs = result.get('logs', {})
    def has(field, value, **extra):
        return any(value in r.get(field, '').split(',') and
                   all(v in r.get(k, '').split(',') for k, v in extra.items()) for r in rows)
    def event(producer, name):
        return 'PROTOCOL_EVENT: ' + name in logs.get(producer, [])
    registration = event('amf', 'Registration complete') and event('ue', 'Registration accept')
    authentication = has('nas-5gs.mm.message_type', '0x56', **{'ngap.procedureCode':'4'}) and has(
        'nas-5gs.mm.message_type', '0x57', **{'ngap.procedureCode':'46'})
    pfcp = has('pfcp.msg_type','50') and has('pfcp.msg_type','51', **{'pfcp.cause':'1'})
    counts = Counter()
    for row in rows:
        if '0xff' not in row.get('gtp.message', '').split(','):
            continue
        src = row.get('ip.src','').split(',')[0]
        dst = row.get('ip.dst','').split(',')[0]
        if (src,dst) in [('10.77.0.1','10.77.0.2'),('10.77.0.2','10.77.0.1')]:
            counts[(src,dst,row.get('icmp.type'))] += 1
    wire_pings = all(counts[(s,d,i)] >= 3 for s,d in [('10.77.0.1','10.77.0.2'),('10.77.0.2','10.77.0.1')] for i in ['0','8'])
    exits=result.get('process_exits',{})
    checks = {
        'NGAP setup':has('ngap.procedureCode','21', **{'ngap.successfulOutcome_element':'1'}),
        'F1 setup':has('f1ap.procedureCode','1', **{'f1ap.successfulOutcome_element':'1'}),
        'RRC establishment':has('nr-rrc.rrcSetup_element','1') and has('nr-rrc.rrcSetupComplete_element','1'),
        'NGAP NAS transport':has('nas-5gs.mm.message_type','0x41', **{'ngap.procedureCode':'15'}),
        'NAS authentication':authentication and registration,
        # Completion is encrypted with NEA2. This composite requires the actual
        # command plus acceptance by both native endpoints, not guessed plaintext.
        'NAS security':has('nas-5gs.mm.message_type','0x5d') and authentication and registration,
        'NAS registration':registration,
        'PDU establishment':event('ue','PDU session establishment accept') and pfcp and user_plane_interface_verified,
        'PFCP session':pfcp,
        'Bidirectional GTP-U':pfcp and user_plane_interface_verified and wire_pings and exits.get('ping_up')==0 and exits.get('ping_down')==0,
    }
    return {'stages':{k:'PASS' if v else 'BLOCKED' for k,v in checks.items()},
            'all_required_protocol_evidence':all(checks.values()),
            'cleanup':('FORCED_TERMINATION_RECORDED' if any(type(v) is int and v<0 for v in exits.values()) else
                       'INCOMPLETE' if not exits or any(type(v) is not int for v in exits.values()) else 'NORMAL_EXITS'),
            'scope':'Native disposable profile-based protocol validation only; no Kubernetes/OSM deployment qualification',
            'security_evidence':'Security command plus successful native registration; encrypted completion not decoded as plaintext'}
