"""Real OS-process and loopback-listener failures; **NOT** native 5G fault qualification.

No Kubernetes, radio, OSM, Docker, networking namespaces, packet capture or
3GPP procedures. This is a *disposable local analogue* of DU, CU, AMF and
F1/NGAP causality: exact owned subprocess is SIGKILLed, or one of its own
127.0.0.1 listeners is closed. The existing six-scenario diagnosis evaluator
runs on explicitly HOST-SOURCED analogue observations; it must not treat them
as independent Kubernetes/SCTP evidence. It demonstrates causal rule behavior
when a real process/socket failure occurs, not validation of a real DU/AMF.

Usage (within the existing Dell repo):
  python3 -B -m scripts.assurance.owned_process_fault_drill --preflight
  python3 -B -m scripts.assurance.owned_process_fault_drill --all --save
  python3 -B -m scripts.assurance.owned_process_fault_drill --scenario du_failure --verify-seconds 60 --save
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import select
import signal
import socket
import subprocess
import sys
import time

from .research_faults import evaluate, verify_healthy_window

EXPECTED = Path('/home/administrator/rajdeep/dell-fresh-installer')
EXPERIMENTS = {
    'du_failure': ('f1',),
    'cu_failure': ('f1', 'ngap'),
    'amf_unavailable': ('ngap',),
    'f1_failure': ('f1',),
    'ngap_loss': ('ngap',),
}
ROOT_CODES = {
    'du_failure': 'DU_WORKLOAD_UNREADY',
    'cu_failure': 'CU_WORKLOAD_UNREADY',
    'amf_unavailable': 'AMF_READINESS',
    'f1_failure': 'F1_TRANSPORT_PATH',
    'ngap_loss': 'NGAP_TRANSPORT_PATH',
}
DEPENDENCIES = {
    'du_failure': ('f1_failure',),
    'cu_failure': ('f1_failure', 'ngap_loss'),
    'amf_unavailable': ('ngap_loss',),
    'f1_failure': (),
    'ngap_loss': (),
}

class DrillUnavailable(RuntimeError):
    pass


def _bind(port: int = 0) -> socket.socket:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP)
    try:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(('127.0.0.1', port))
        listener.listen(4)
        listener.setblocking(False)
        return listener
    except Exception:
        listener.close()
        raise


def _worker(roles: tuple[str, ...]) -> int:
    if not roles or len(roles) > 2 or not set(roles) <= {'f1', 'ngap'}:
        return 3
    ports: dict[str,int] = {}
    live: dict[str,socket.socket] = {}
    try:
        for role in roles:
            live[role] = _bind()
            ports[role] = live[role].getsockname()[1]
        print(json.dumps({'ready': ports}), flush=True)
        deadline = time.monotonic() + 105  # Orphan worker exits without parent.
        while time.monotonic() < deadline:
            r,_,_ = select.select([sys.stdin, *live.values()], [], [], 0.2)
            for fd in r:
                if fd is sys.stdin:
                    command = sys.stdin.readline().strip().split()
                    if len(command) == 2 and command[0] == 'CLOSE' and command[1] in ports:
                        name = command[1]
                        if name not in live:
                            print(json.dumps({'ack':'already_closed'}),flush=True)
                        else:
                            live.pop(name).close()
                            print(json.dumps({'ack':'closed','role':name}),flush=True)
                    elif len(command) == 2 and command[0] == 'OPEN' and command[1] in ports:
                        name = command[1]
                        if name in live:
                            print(json.dumps({'ack':'already_open'}),flush=True)
                        else:
                            live[name] = _bind(ports[name])
                            print(json.dumps({'ack':'opened','role':name}),flush=True)
                    elif command == ['STOP']:
                        return 0
                    else:
                        return 3
                else:
                    try:
                        conn,_=fd.accept()
                        with conn:
                            conn.settimeout(1)
                            conn.sendall(b'LOCAL_OK')
                    except OSError:
                        pass
        return 0
    finally:
        for sock in live.values():
            sock.close()


def _receive_json(proc: subprocess.Popen, *, timeout=4.0) -> dict:
    if proc.stdout is None:
        raise DrillUnavailable('Worker stdout unavailable')
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        r,_,_=select.select([proc.stdout],[],[],min(0.2,end-time.monotonic()))
        if r:
            line=proc.stdout.readline()
            if len(line)>2048:
                raise DrillUnavailable('Worker output exceeds bound')
            try:
                value=json.loads(line)
            except (ValueError,TypeError):
                raise DrillUnavailable('Malformed worker reply') from None
            if not isinstance(value,dict):
                raise DrillUnavailable('Unexpected worker reply')
            return value
        if proc.poll() is not None:
            raise DrillUnavailable('Worker terminated before readiness')
    raise DrillUnavailable('Worker response timed out')


def _probe(port: int) -> bool:
    if type(port) is not int or not 1<=port<=65535:
        raise DrillUnavailable('Unsafe loopback port')
    try:
        with socket.create_connection(('127.0.0.1',port),timeout=0.5) as s:
            s.settimeout(0.5)
            return s.recv(16)==b'LOCAL_OK'
    except (OSError,TimeoutError):
        return False


def _spawn(roles: tuple[str,...]) -> tuple[subprocess.Popen,dict[str,int]]:
    argv=[sys.executable,'-B','-m','scripts.assurance.owned_process_fault_drill',
          '--worker',*roles]
    proc=subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL,text=True,bufsize=1,close_fds=True)
    try:
        ready=_receive_json(proc)
        ports=ready.get('ready')
        if (not isinstance(ports,dict) or set(ports)!=set(roles)
                or any(type(x) is not int or not 1<=x<=65535 for x in ports.values())
                or len(set(ports.values()))!=len(ports)):
            raise DrillUnavailable('Worker did not report exact owned listeners')
        if proc.poll() is not None or not all(_probe(p) for p in ports.values()):
            raise DrillUnavailable('Worker readiness probe failed')
        return proc,ports
    except Exception:
        _stop(proc)
        raise


def _stop(proc: subprocess.Popen | None) -> None:
    if proc is None:
        return
    try:
        if proc.poll() is None:
            proc.kill()  # Only the Popen child owned by this invocation.
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        raise DrillUnavailable('Owned worker did not stop')
    finally:
        for pipe in (proc.stdin,proc.stdout):
            if pipe is not None:
                pipe.close()


def _command(proc: subprocess.Popen, command: str, role: str, ack: str) -> None:
    if proc.poll() is not None or proc.stdin is None:
        raise DrillUnavailable('Owned worker not alive')
    proc.stdin.write(f'{command} {role}\n');proc.stdin.flush()
    response=_receive_json(proc)
    if response != {'ack':ack,'role':role}:
        raise DrillUnavailable('Worker did not acknowledge controlled listener action')


def _observe_reachability(ports: dict[str,int],want: bool) -> bool:
    # Several independent connect attempts to avoid classifying a racing close.
    for _ in range(3):
        if all(_probe(p) is want for p in ports.values()):
            return True
        time.sleep(0.1)
    return False


def _analogue_evidence(name: str, *, now: float) -> dict:
    # These are HOST observations of an owned **surrogate** and cannot represent
    # Kubernetes readiness or F1/NGAP SCTP status. This is deliberately single
    # source: the existing engine must return insufficient independent evidence.
    values={
        'du_failure':{'du_ready':False,'f1_connected':False,'node_ready':True,'cu_ready':True},
        'cu_failure':{'cu_ready':False,'f1_connected':False,'ngap_connected':False,
                      'node_ready':True,'du_ready':True,'amf_ready':True},
        'amf_unavailable':{'amf_ready':False,'amf_service_reachable':False,
                           'ngap_connected':False,'cu_ready':True,'node_ready':True},
        'f1_failure':{'f1_connected':False,'du_ready':True,'cu_ready':True,
                      'f1_path_reachable':False},
        'ngap_loss':{'ngap_connected':False,'amf_ready':True,'cu_ready':True,
                     'ngap_path_reachable':False},
    }[name]
    return {'schema_version':1,'observations':{
        key:{'value':value,'source':'host','at':now} for key,value in values.items()}}


def _verify_window(proc: subprocess.Popen, ports: dict[str,int], seconds: int) -> dict:
    if seconds not in (0,60):
        raise DrillUnavailable('Only immediate or 60-second verification allowed')
    samples=[]
    started=time.monotonic()
    while True:
        healthy=proc.poll() is None and all(_probe(port) for port in ports.values())
        samples.append((time.monotonic(),healthy))
        if not healthy:
            break
        if time.monotonic()-started>=seconds:
            break
        time.sleep(min(10.,max(0.,seconds-(time.monotonic()-started))))
    sustained=(seconds==60 and verify_healthy_window(samples,seconds=60,max_gap=21))
    if seconds==60 and not sustained:
        status='FAILED_60S_VERIFICATION'
    elif seconds==0 and samples[0][1]:
        status='IMMEDIATE_ONLY_NOT_60S'
    elif sustained:
        status='VERIFIED_60S_LOCAL_SURROGATE'
    else:
        status='UNHEALTHY'
    return {'status':status,'samples':len(samples),
            'duration_seconds':round(samples[-1][0]-samples[0][0],3),
            'all_healthy':all(x[1] for x in samples)}


def run_one(name: str, *, verify_seconds: int=0) -> dict:
    if name not in EXPERIMENTS:
        raise DrillUnavailable('Unknown local analogue scenario')
    if verify_seconds not in (0,60):
        raise DrillUnavailable('Unsupported verification window')
    proc=None
    replacement=None
    roles=EXPERIMENTS[name]
    try:
        proc,ports=_spawn(roles)
        if not _observe_reachability(ports,True):
            raise DrillUnavailable('Baseline listener not healthy')
        if name in ('du_failure','cu_failure','amf_unavailable'):
            proc.kill()
            returncode=proc.wait(timeout=3)
            if returncode != -signal.SIGKILL or proc.poll() is None:
                raise DrillUnavailable('Actual owned subprocess termination not proved')
            if not _observe_reachability(ports,False):
                raise DrillUnavailable('Post-termination loopback loss not proved')
            event='OWNED_SUBPROCESS_EXITED_SIGKILL'
        else:
            _command(proc,'CLOSE',roles[0],'closed')
            if proc.poll() is not None or not _observe_reachability(ports,False):
                raise DrillUnavailable('Live-process loopback listener loss not proved')
            event='OWNED_LOOPBACK_LISTENER_CLOSED_PROCESS_ALIVE'
        clock=time.time()
        original=evaluate(_analogue_evidence(name,now=clock),now=clock)
        root=next(item for item in original['diagnoses'] if item['scenario']==name)
        deps={child:next(item for item in original['diagnoses'] if item['scenario']==child)
              for child in DEPENDENCIES[name]}
        if (root['cause_code']!=ROOT_CODES[name] or
            root['status']!='INSUFFICIENT_INDEPENDENT_EVIDENCE' or
            any(child['status']!='DEPENDENT_SYMPTOM' or name not in child['inhibited_by']
                for child in deps.values())):
            raise DrillUnavailable('Original Layer 3 causal/inhibition rule did not match owned event')
        # Recover only the owned worker; never a production Kubernetes resource.
        if name in ('du_failure','cu_failure','amf_unavailable'):
            replacement,new_ports=_spawn(roles)
        else:
            _command(proc,'OPEN',roles[0],'opened')
            replacement,new_ports=proc,ports
        if not _observe_reachability(new_ports,True):
            raise DrillUnavailable('Owned local service did not recover')
        verify=_verify_window(replacement,new_ports,verify_seconds)
        if not verify['all_healthy'] or (verify_seconds==60 and verify['status']!='VERIFIED_60S_LOCAL_SURROGATE'):
            raise DrillUnavailable('Local service recovery verification failed')
        return {
            'scenario':name,'actual_local_failure_verified':True,
            'actual_local_failure_event':event,
            'primary_root_cause_analogue':ROOT_CODES[name],
            'original_layer3_status':root['status'],
            'dependent_symptoms_suppressed':sorted(deps),
            'source_category':'HOST_ONLY_NOT_INDEPENDENT_5G_EVIDENCE',
            'recovery_target':'OWNED_DISPOSABLE_LOCAL_PROCESS_OR_LISTENER',
            'recovery':verify,'native_5g_fault_qualified':False,
            'native_3gpp_procedure_verified':False,
            'live_kubernetes_mutations':0,
        }
    finally:
        # If replacement == original, do not close twice.
        if replacement is not None and replacement is not proc:
            _stop(replacement)
        _stop(proc)


def _save(payload: dict) -> Path:
    root=Path(__file__).resolve().parents[2]
    target=root/'evidence'/'layer3-six-scenarios'
    target.mkdir(parents=True,exist_ok=True)
    name='owned-local-faults-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')+'.json'
    path=target/name
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'w',encoding='utf-8') as f:
        json.dump(payload,f,indent=2,sort_keys=True,allow_nan=False)
        f.write('\n');f.flush();os.fsync(f.fileno())
    return path


def main(argv=None)->int:
    p=argparse.ArgumentParser(description=__doc__)
    group=p.add_mutually_exclusive_group(required=True)
    group.add_argument('--preflight',action='store_true')
    group.add_argument('--all',action='store_true')
    group.add_argument('--scenario',choices=sorted(EXPERIMENTS))
    group.add_argument('--worker',nargs='+',choices=('f1','ngap'),help=argparse.SUPPRESS)
    p.add_argument('--verify-seconds',type=int,choices=(0,60),default=0)
    p.add_argument('--save',action='store_true')
    args=p.parse_args(argv)
    if args.worker:
        return _worker(tuple(args.worker))
    repo=Path(__file__).resolve().parents[2]
    if repo!=EXPECTED or not (repo/'.git').is_dir():
        print(json.dumps({'status':'BLOCKED_WRONG_REPOSITORY','live_kubernetes_mutations':0}))
        return 2
    if args.all and args.verify_seconds!=0:
        print(json.dumps({'status':'BLOCKED_USE_60_SECONDS_FOR_SINGLE_SCENARIO'}))
        return 2
    if args.preflight:
        output={'status':'PREFLIGHT_PASS','mode':'LOCAL_DISPOSABLE_PROCESS_ONLY',
                'real_native_5g_faults_qualified':0,
                'scope':['127.0.0.1','owned_subprocesses'],
                'does_not_use':['kubectl','kubernetes','sctp','3gpp','docker','sudo'],
                'live_kubernetes_mutations':0,'recovery_executor':'NO_KUBERNETES_EXECUTOR'}
        print(json.dumps(output,indent=2,sort_keys=True))
        return 0
    results=[]
    try:
        for name in EXPERIMENTS if args.all else (args.scenario,):
            results.append(run_one(name,verify_seconds=args.verify_seconds))
    except (DrillUnavailable,OSError,ValueError,subprocess.SubprocessError) as exc:
        print(json.dumps({'status':'DRILL_INCONCLUSIVE','reason':type(exc).__name__,
                          'completed_scenarios':len(results),
                          'real_native_5g_faults_qualified':0,
                          'live_kubernetes_mutations':0}))
        return 2
    payload={
        'status':'LOCAL_SURROGATE_CAUSAL_DRILLS_PASSED',
        'mode':'REAL_OWNED_OS_FAILURES_NOT_NATIVE_5G',
        'actual_local_failure_count':len(results),
        'native_5g_faults_qualified':0,
        'scenario_ue_registration_failure':'NOT_TESTED_NO_NATIVE_NAS_PROCEDURE',
        'results':results,
        'live_kubernetes_mutations':0,
        'autonomous_kubernetes_recovery':'DISABLED',
    }
    if args.save:
        try:
            payload['report_path']=str(_save(payload))
        except OSError:
            print(json.dumps({'status':'EVIDENCE_WRITE_FAILED','live_kubernetes_mutations':0}))
            return 2
    print(json.dumps(payload,indent=2,sort_keys=True))
    return 0

if __name__=='__main__':
    raise SystemExit(main())
