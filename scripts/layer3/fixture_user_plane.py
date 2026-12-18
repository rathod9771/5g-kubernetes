"""Bind disposable UE traffic to its current TUN and decoded PFCP allocation.

No network operations. Only the isolated fixture's 10.45.0.0/24 pool is admitted.
This does not identify subscribers or admit addresses in shared deployments.
"""
import ipaddress


def current_ue_interface(interfaces, pfcp_addresses):
    candidates=[]
    for row in interfaces:
        if not row.get('ifname','').startswith('oaitun_ue'):
            continue
        for address in row.get('addr_info',[]):
            try:ip=ipaddress.ip_address(address.get('local',''))
            except ValueError:continue
            if ip in ipaddress.ip_network('10.45.0.0/24') and str(ip) not in ('10.45.0.0','10.45.0.1','10.45.0.255'):
                candidates.append((row['ifname'],str(ip)))
    if len(candidates)!=1:
        raise ValueError('Missing or ambiguous UE TUN allocation')
    interface,address=candidates[0]
    if address not in pfcp_addresses:
        raise ValueError('UE TUN address lacks decoded PFCP allocation')
    if any(a.get('local')=='10.45.0.1' for row in interfaces for a in row.get('addr_info',[])):
        raise ValueError('UPF gateway must be in a separate namespace')
    return interface,address
