#!/usr/bin/env python3
"""L3-R31.1: 5G F1AP/NGAP bounded passive protocol evidence (never remediation).

Modes:
 --self-test   Isolated fake field-row verification only.
 --preflight   Read-only local admission; never opens a packet capture.
 --capture     Explicit short passive TShark observation; no -w/PCAP retention.
 --decode FILE Offline decode of an EXISTING capture, not a network operation.

Security properties:
 - Requires non-root execution; never invokes sudo or changes capture permissions.
 - Never prints IP addresses, subscriber identities, raw packets, or decoded IEs.
 - Counts only F1/NG Setup Request, Response, Failure dissection indicators.
 - Peer matching is within observed 5-tuples only; no Kubernetes identity claim.
 - No journal, OSM, Kubernetes, service, or deployment modifications.
 - A live successful-looking pair is NOT independent research-grade authentication.
"""
from __future__ import annotations
import argparse
from collections import Counter
import json
import grp
import stat
import os
from pathlib import Path
import shutil
import signal
import sqlite3
import subprocess
import sys
import time
from datetime import datetime, timezone

SCRIPT_MARKER = 'L3_R31_PASSIVE_PROTOCOL_EVIDENCE_V2'
# Fields are documented in Wireshark's F1AP/NGAP display-filter references.
FIELD_NAMES = (
    'frame.time_epoch', 'ip.src', 'ip.dst', 'ipv6.src', 'ipv6.dst',
    'sctp.srcport', 'sctp.dstport',
    'f1ap.F1SetupRequest_element', 'f1ap.F1SetupResponse_element', 'f1ap.F1SetupFailure_element',
    'ngap.NGSetupRequest_element', 'ngap.NGSetupResponse_element', 'ngap.NGSetupFailure_element',
)
MARKERS = {
    'f1ap': ('f1_request', 'f1_response', 'f1_failure', 38472, (7,8,9)),
    'ngap': ('ng_request', 'ng_response', 'ng_failure', 38412, (10,11,12)),
}
MAX_LINES = 512
MAX_OUTPUT_BYTES = 1_500_000


def _epoch(raw):
    try:
        value = float(raw)
        if not (1_500_000_000 <= value < 4_000_000_000): return None
        return value
    except (ValueError, TypeError):
        return None


def _endpoint_pair(fields):
    src = fields[1] or fields[3]
    dst = fields[2] or fields[4]
    a, b = fields[5], fields[6]
    if not (src and dst and a.isdigit() and b.isdigit()): return None
    x, y = (src, int(a)), (dst, int(b))
    if not (0 <= x[1] <= 65535 and 0 <= y[1] <= 65535): return None
    return x, y


def interpret(lines):
    """Only aggregates are returned. Network endpoint values never escape memory."""
    counts = Counter()
    events = {'f1ap': [], 'ngap': []}
    rejected = 0
    for i, line in enumerate(lines):
        if i >= MAX_LINES: break
        fields = line.rstrip('\r\n').split('\t')
        if len(fields) != len(FIELD_NAMES):
            rejected += 1
            continue
        when = _epoch(fields[0])
        endpoints = _endpoint_pair(fields)
        if when is None or endpoints is None:
            rejected += 1
            continue
        counts['sctp_field_rows'] += 1
        for name, (req, resp, fail, service_port, offsets) in MARKERS.items():
            if service_port not in (endpoints[0][1], endpoints[1][1]):
                continue
            for idx, event_type in zip(offsets, ('request','response','failure')):
                if fields[idx]:
                    counts[f'{name}_{event_type}'] += 1
                    events[name].append((event_type, when, endpoints))
    verdict = {}
    for name, items in events.items():
        # A reversed endpoint pair and ordered timestamps are necessary,
        # but not sufficient: association ID, transaction ID, IEs and native
        # Pod->IP bindings are not authenticated by this tool.
        pairs = 0
        for typ, when, (a,b) in items:
            if typ != 'request': continue
            if any(t == 'response' and a == other[1] and b == other[0] and
                   0 <= moment - when <= 120 for t,moment,other in items):
                pairs += 1
        verdict[name] = {
            'request_indicators': counts[f'{name}_request'],
            'response_indicators': counts[f'{name}_response'],
            'failure_indicators': counts[f'{name}_failure'],
            'reverse_direction_ordered_pairs': pairs,
            'classification': ('DECODED_PAIR_INDICATORS_ONLY' if pairs
                               else 'FAILURE_INDICATOR_NOT_CURRENT_CAUSE' if counts[f'{name}_failure']
                               else 'INCOMPLETE_PROCEDURE_INDICATORS' if items
                               else 'NO_SETUP_INDICATORS_OBSERVED'),
            'independent_procedure_authentication': False,
        }
    return {'rows_with_sctp_endpoints': counts['sctp_field_rows'],
            'unrecognized_rows': rejected, 'f1ap': verdict['f1ap'],
            'ngap': verdict['ngap'], 'production_execution': 'DISABLED'}


def _test_row(ts, src, dst, sport, dport, field):
    values = ['']*len(FIELD_NAMES)
    values[:7] = [str(ts),src,dst,'','',str(sport),str(dport)]
    values[field] = '1'
    return '\t'.join(values)


def self_test():
    base=1796900000
    assert interpret([])['ngap']['classification']=='NO_SETUP_INDICATORS_OBSERVED'
    f1=[_test_row(base,'10.0.0.1','10.0.0.2',40500,38472,7),
        _test_row(base+1,'10.0.0.2','10.0.0.1',38472,40500,8)]
    outcome=interpret(f1)
    assert outcome['f1ap']['reverse_direction_ordered_pairs']==1
    assert outcome['f1ap']['independent_procedure_authentication'] is False
    reversed_time=[f1[0],_test_row(base-1,'10.0.0.2','10.0.0.1',38472,40500,8)]
    assert interpret(reversed_time)['f1ap']['reverse_direction_ordered_pairs']==0
    wrong_flow=[f1[0],_test_row(base+1,'10.0.0.2','10.0.0.1',38472,50123,8)]
    assert interpret(wrong_flow)['f1ap']['reverse_direction_ordered_pairs']==0
    ng=[_test_row(base,'10.0.0.3','10.0.0.4',50233,38412,10),
        _test_row(base+2,'10.0.0.4','10.0.0.3',38412,50233,11)]
    assert interpret(ng)['ngap']['reverse_direction_ordered_pairs']==1
    assert interpret([_test_row(base,'10.0.0.3','10.0.0.4',50233,38412,12)])['ngap']['failure_indicators']==1
    assert interpret(['bad', '\t'.join(['']*len(FIELD_NAMES))])['unrecognized_rows']==2
    assert interpret([_test_row(base,'10.0.0.1','10.0.0.2',1234,2345,7)])['f1ap']['request_indicators']==0
    assert classify_tshark_failure(b'You do not have permission to capture on that device')=='CAPTURE_PERMISSION_DENIED'
    assert classify_tshark_failure(b'operation not permitted')=='CAPTURE_PERMISSION_DENIED'
    assert classify_tshark_failure(b'no such device')=='CAPTURE_INTERFACE_UNAVAILABLE'
    assert classify_tshark_failure(b'pcap_compile: syntax error in filter')=='BPF_FILTER_REJECTED'
    assert classify_tshark_failure(b"Some fields aren't valid")=='DISSECTOR_FIELD_REJECTED'
    assert classify_tshark_failure(b'unknown failure secret=123')=='UNCLASSIFIED_CAPTURE_ERROR'
    print('L3_R31_V2_OFFLINE_SELF_TEST=PASS (14 checks); no network or journal access')


def read_local_governance(repo):
    db_path=repo/'.runtime'/'assurance.sqlite'
    if not db_path.is_file() or db_path.is_symlink():
        return 'UNAVAILABLE'
    db=sqlite3.connect(db_path.resolve().as_uri()+'?mode=ro',uri=True,timeout=.3)
    try:
        db.execute('PRAGMA query_only=ON')
        row=db.execute("SELECT data FROM objects WHERE kind='control' AND id='governance'").fetchone()
        if not row: return 'MISSING'
        obj=json.loads(row[0]);
        return 'OBSERVE_ONLY' if obj=={'mode':'OBSERVE_ONLY','emergency_stop':False} else 'BLOCKED'
    except (sqlite3.Error,ValueError,TypeError):
        return 'UNAVAILABLE'
    finally: db.close()


def check_binary():
    binary=shutil.which('tshark')
    if not binary: return None,'NOT_INSTALLED'
    try:
        p=subprocess.run([binary,'-v'],capture_output=True,text=True,timeout=7,check=False)
        if p.returncode!=0: return None,'VERSION_CHECK_FAILED'
        version=p.stdout.splitlines()[0][:120] if p.stdout else 'UNKNOWN'
        return binary,version
    except (OSError,subprocess.TimeoutExpired):
        return None,'VERSION_CHECK_FAILED'


def verify_dissector_fields(binary):
    """Bounded local TShark registry inspection; no capture or network operation."""
    try:
        result=subprocess.run([binary, '-G', 'fields'], capture_output=True,
                              timeout=20, check=False)
    except (OSError,subprocess.TimeoutExpired):
        return False, 'FIELD_REGISTRY_UNAVAILABLE'
    if result.returncode != 0 or len(result.stdout) > 100_000_000:
        return False, 'FIELD_REGISTRY_UNAVAILABLE'
    data=result.stdout
    missing=[f for f in FIELD_NAMES if b'\t'+f.encode()+b'\t' not in data]
    if missing:
        # Field names themselves aren't confidential; no packet contents printed.
        return False, 'MISSING_FIELDS:'+','.join(missing[:8])
    return True, 'ALL_SETUP_FIELDS_PRESENT'


def ensure_safe_context(repo):
    if os.geteuid()==0: raise RuntimeError('Root execution refused; no sudo')
    if read_local_governance(repo)!='OBSERVE_ONLY':
        raise RuntimeError('Production assurance governance unavailable or not OBSERVE_ONLY')


def preflight(repo):
    ensure_safe_context(repo)
    binary,version=check_binary()
    fields_ok, fields_note = verify_dissector_fields(binary) if binary else (False, 'TSHARK_UNAVAILABLE')
    if not fields_ok: binary=None
    print('========== L3-R31 PASSIVE PROTOCOL PREFLIGHT ==========')
    print('Assurance journal governance: OBSERVE_ONLY (read only)')
    print('TShark:',version)
    print('TShark setup field registry:',fields_note)
    print('Capture source: user-space passive interface any; SCTP 38412/38472 only')
    print('Packet contents retained by this script: NO')
    print('SCTP ports are a heuristic; dynamic ports may not be observed.')
    print('No setup messages is INCONCLUSIVE, not failure.')
    print('Independent decoded current procedure authentication: PENDING')
    print('Kubernetes, OSM, journal writes, restarts, and recovery: NONE')
    print('L3_R31_PREFLIGHT='+('READY_FOR_EXPLICIT_CAPTURE_ATTEMPT' if binary else 'BLOCKED_TSHARK_UNAVAILABLE'))
    return binary


def classify_tshark_failure(stderr):
    """Only fixed, reviewed error categories; no raw stderr or capture data."""
    msg=stderr.decode('utf-8','replace').casefold() if isinstance(stderr,bytes) else str(stderr).casefold()
    # Privilege error is the most useful branch; check before missing helper.
    if any(word in msg for word in (
        'permission denied', 'operation not permitted', "don't have permission",
        'not permitted to capture', 'insufficient privileges',
        'no permission to capture', 'do not have permission', 'not allowed to capture')):
        return 'CAPTURE_PERMISSION_DENIED'
    if any(word in msg for word in (
        'dumpcap: command not found', 'could not find dumpcap',
        'dumpcap was not found', 'could not run dumpcap',
        "couldn't run dumpcap", 'dumpcap executable not found')):
        return 'DUMPCAP_HELPER_UNAVAILABLE'
    if any(word in msg for word in (
        'no such device', 'no interfaces found', 'no capture interfaces',
        'not a valid interface', 'not a capture device',
        "interface 'any' not found", 'does not support packet capture')):
        return 'CAPTURE_INTERFACE_UNAVAILABLE'
    if any(word in msg for word in (
        'syntax error in filter', 'invalid capture filter', 'invalid filter expression',
        'pcap_compile', 'capture filter is invalid', 'expression rejects all')):
        return 'BPF_FILTER_REJECTED'
    if any(word in msg for word in (
        'some fields aren\'t valid', 'invalid field', 'unknown field',
        'field not found', 'invalid -e option')):
        return 'DISSECTOR_FIELD_REJECTED'
    if any(word in msg for word in (
        'error creating temporary file', 'no space left on device',
        'not enough disk space', 'failed to create capture file')):
        return 'TEMP_STORAGE_UNAVAILABLE'
    return 'UNCLASSIFIED_CAPTURE_ERROR'


def privilege_inventory():
    """Report permission state without editing package, group or capabilities."""
    dumpcap=shutil.which('dumpcap')
    try:
        group=grp.getgrnam('wireshark')
    except KeyError:
        group=None
    groups=os.getgroups()
    info={
        'dumpcap_available':bool(dumpcap),
        'wireshark_group_exists':group is not None,
        'current_session_in_wireshark_group':bool(group and group.gr_gid in groups),
        'dumpcap_setuid':False,
        'dumpcap_setgid':False,
        'dumpcap_net_caps_present':False,
        'dumpcap_getcap_status':'UNAVAILABLE',
    }
    if dumpcap:
        mode=os.stat(dumpcap).st_mode
        info['dumpcap_setuid']=bool(mode&stat.S_ISUID)
        info['dumpcap_setgid']=bool(mode&stat.S_ISGID)
        getcap=shutil.which('getcap')
        if getcap:
            try:
                p=subprocess.run([getcap,dumpcap],capture_output=True,timeout=4,check=False)
                caps=p.stdout.decode('utf-8','replace').casefold()[:1000]
                info['dumpcap_getcap_status']='CHECKED' if p.returncode==0 else 'UNAVAILABLE'
                info['dumpcap_net_caps_present']=('cap_net_raw' in caps and 'cap_net_admin' in caps)
            except (OSError,subprocess.TimeoutExpired):pass
    return info


def diagnose(repo):
    """Operator-initiated <=3s filtered probe; never prints packets, stderr or IPs."""
    ensure_safe_context(repo)
    binary,version=check_binary()
    print('========== L3-R31.1 SANITIZED CAPTURE DIAGNOSTIC ==========')
    print('Governance: OBSERVE_ONLY; user: non-root; executor: DISABLED')
    print('TShark:',version)
    if not binary:
        print('DIAGNOSTIC=BLOCKED_TSHARK_UNAVAILABLE')
        return 2
    registry,note=verify_dissector_fields(binary)
    print('Decoder registry:',note)
    if not registry:
        print('DIAGNOSTIC=BLOCKED_FIELDS')
        return 2
    print('Helper privilege inventory:',json.dumps(privilege_inventory(),sort_keys=True))
    try:
        listed=subprocess.run([binary,'-D'],capture_output=True,timeout=8,check=False)
        if listed.returncode==0:
            interfaces=listed.stdout.decode('utf-8','replace').splitlines()
            # Only a count and existence of 'any'; no interface names printed.
            print('Interface enumeration: PASS; count:',len(interfaces),
                  '; any listed:',any(x.strip().split(' ',1)[-1].startswith('any ') or
                                      ' (any)' in x or x.strip().endswith(' any') for x in interfaces))
        else:
            print('Interface enumeration: FAILED; category:',classify_tshark_failure(listed.stderr),
                  '; exit code:',listed.returncode)
    except (OSError,subprocess.TimeoutExpired):
        print('Interface enumeration: UNAVAILABLE_OR_TIMEOUT')
    # Same capture option family as --capture, but three seconds; no PCAP is requested.
    cmd=[binary,'-i','any','-p','-l','-a','duration:3','-c','16','-s','4096',
         '-f','sctp port 38412 or sctp port 38472',*fields_args()]
    try:
        p=subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
        try:
            stdout,stderr=p.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            try:os.killpg(p.pid,signal.SIGKILL)
            except ProcessLookupError:pass
            p.communicate()
            print('Capture probe: TIMEOUT; process group terminated')
            return 2
    except OSError:
        print('Capture probe: EXECUTION_UNAVAILABLE')
        return 2
    if len(stdout)>MAX_OUTPUT_BYTES or len(stderr)>500_000:
        print('Capture probe: OUTPUT_BUDGET_EXCEEDED')
        return 2
    if p.returncode:
        print('Capture probe: FAILED; category:',classify_tshark_failure(stderr),
              '; exit code:',p.returncode)
        print('DIAGNOSTIC=CAPTURE_UNAVAILABLE; no privilege changes applied')
        return 2
    print('Capture probe: PASS; decoded-row output withheld; setup authentication NOT established')
    print('DIAGNOSTIC=PASS; optional original bounded capture may be retried manually')
    return 0


def bounded_tshark(cmd, timeout):
    """Limit stdout/stderr and subprocess lifetime, without shell/redirection."""
    proc=subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                          start_new_session=True)
    try:
        out,err=proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid,signal.SIGKILL)
        proc.communicate()
        raise RuntimeError('Capture/decode timed out')
    if len(out)>MAX_OUTPUT_BYTES or len(err)>500_000:
        raise RuntimeError('Capture/decode exceeded output budget')
    if proc.returncode:
        raise RuntimeError('TShark returned nonzero; category='+classify_tshark_failure(err)+'; exit_code='+str(proc.returncode)+' (raw stderr withheld)')
    return out.decode('utf-8','replace').splitlines()


def fields_args():
    arr=['-n','-T','fields','-E','separator=/t','-E','occurrence=f']
    for name in FIELD_NAMES:
        arr += ['-e',name]
    return arr


def output_result(out, mode):
    print('========== L3-R31',mode,'==========')
    print(json.dumps(out,indent=2,sort_keys=True))
    print('Note: field indicators are not authenticated 3GPP IE/transaction or current Pod identity evidence.')
    print('No raw packets, IP addresses, subscriber identifiers or credentials printed.')
    print('Capture files created by script: 0; journal writes: 0; recovery: DISABLED')
    print('L3_R31_'+mode+'_COMPLETE')


def capture(repo, seconds=20):
    binary=preflight(repo)
    if not binary: return 2
    if seconds not in (15,20,30): raise RuntimeError('Capture must be 15, 20, or 30 seconds')
    # -p: no promiscuous mode. No -w. Explicit BPF SCTP port filter.
    cmd=[binary,'-i','any','-p','-l','-a',f'duration:{seconds}',
         '-c','256','-s','4096','-f','sctp port 38412 or sctp port 38472',
         *fields_args()]
    try: rows=bounded_tshark(cmd,seconds+20)
    except RuntimeError as exc:
        print('L3_R31_CAPTURE=UNAVAILABLE ('+str(exc)+')')
        print('No restart/fault injection permitted. Do not elevate privileges automatically.')
        return 2
    output_result(interpret(rows),'PASSIVE_CAPTURE')
    return 0


def decode(repo, path):
    ensure_safe_context(repo)
    p=Path(path).expanduser()
    if p.is_symlink() or not p.is_file() or p.stat().st_size>128*1024*1024:
        raise RuntimeError('Existing capture file unavailable, symlinked, or too large')
    binary,version=check_binary()
    if not binary:
        print('L3_R31_DECODE=UNAVAILABLE: tshark not installed')
        return 2
    cmd=[binary,'-r',str(p),'-c','512',*fields_args()]
    try: rows=bounded_tshark(cmd,45)
    except RuntimeError as exc:
        print('L3_R31_DECODE=UNAVAILABLE ('+str(exc)+')')
        return 2
    output_result(interpret(rows),'EXISTING_CAPTURE_DECODE')
    return 0


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    group=ap.add_mutually_exclusive_group(required=True)
    group.add_argument('--self-test',action='store_true')
    group.add_argument('--preflight',action='store_true')
    group.add_argument('--diagnose',action='store_true')
    group.add_argument('--capture',action='store_true')
    group.add_argument('--decode',metavar='EXISTING_PCAP')
    ap.add_argument('--duration',type=int,choices=(15,20,30),default=20)
    args=ap.parse_args()
    repo=Path.cwd()
    if args.self_test:self_test();return 0
    try:
        if args.preflight: return 0 if preflight(repo) else 2
        if args.diagnose:return diagnose(repo)
        if args.capture:return capture(repo,args.duration)
        return decode(repo,args.decode)
    except (OSError,ValueError,RuntimeError) as exc:
        print('L3_R31=BLOCKED ('+str(exc)+')',file=sys.stderr)
        return 2

if __name__=='__main__':raise SystemExit(main())
