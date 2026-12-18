#!/usr/bin/env python3
"""Explicit offline input manifest -> new private KPI journal/report/text metrics.

No cluster access, environment credentials, native executables or subscriptions.
"""
import argparse
import csv
import hashlib
import json
import math
import os
from pathlib import Path
import sys
import time
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from assurance.store import Store
from layer3.protocol_kpi import Ledger,packet_measurements
from layer3.native_integration import verify_file
from layer3.integration_qualification import ARCHITECTURES


def analyze(manifest,output,now):
    if not isinstance(manifest,list) or len(manifest)!=8 or {r['architecture'] for r in manifest}!=set(ARCHITECTURES):raise ValueError('Exactly eight independent architecture receipts required')
    # Validate every input before creating the output journal.
    inputs=[]
    for row in manifest:
        path=Path(row['path']);size=row['bytes']
        if type(size) is not int or not 0<size<=8*1024**2:raise ValueError('Receipt size bound')
        verify_file(path,size,row['sha256']);content=path.read_bytes()
        if len(content)!=size or hashlib.sha256(content).hexdigest()!=row['sha256']:raise ValueError('Receipt drift')
        value=json.loads(content);inputs.append((row,value))
    out=Path(output);os.umask(0o077);out.mkdir(mode=0o700)
    store=Store(out/'protocol-kpi.sqlite');ledger=Ledger(store);results=[]
    for row,value in inputs:
        complete=value.get('collector_status')=='COMPLETED'
        phases={phase:packet_measurements(v.get('decoded_protocol_metadata',[]),complete=complete,binding=row['sha256']) for phase,v in [('initial',value.get('first_phase',{})),('restored',value)]}
        for phase,measurements in phases.items():ledger.ingest(row['architecture'],phase,row['sha256'],measurements)
        fault=value.get('fault',{});a=fault.get('injection_monotonic');b=fault.get('user_plane_restored_monotonic')
        finite=lambda n:type(n) in (int,float) and math.isfinite(n) and n>=0
        restoration=b-a if finite(a) and finite(b) and b>=a else None
        wall=value.get('wall_seconds');peak=value.get('cgroup',{}).get('memory.peak')
        try:peak=int(peak)
        except (TypeError,ValueError):peak=None
        if peak is not None and peak<0:peak=None
        cpu={}
        names=('mongo','seed','decoder','nrf','udr','udm','ausf','pcf','nssf','bsf','upf','smf','amf','cu','du','ue','ping_up','ping_down')
        for phase,snapshot in [('before_fault',fault.get('first_process_cpu',{})),('final_incarnations',value.get('last_process_cpu',{}))]:
            cpu[phase]={name:{k:snapshot[name][k] for k in ('user_seconds','system_seconds')}
                        for name in names if isinstance(snapshot.get(name),dict) and
                        all(finite(snapshot[name].get(k)) for k in ('user_seconds','system_seconds'))}
        # Per-process snapshots exclude already reaped processes and may overlap
        # across phases. Do not sum them into a fabricated whole-run CPU total.
        results.append({'architecture':row['architecture'],'receipt_sha256':row['sha256'],
          'scope':'retained native experiment; not Kubernetes/OSM or autonomous recovery',
          'wall_seconds':wall if finite(wall) else None,'peak_memory_bytes':peak,'whole_run_cpu_seconds':None,
          'process_lifetime_cpu_snapshots':cpu,
          'harness_fault_to_ping_completion_seconds':restoration,'restoration_semantics':'Upper bound to completed verification ping batch, not first restored GTP-U packet or service outage duration',
          'procedure_measurements':phases})
    assert store.verify_audit()
    (out/'metrics.prom').write_text(ledger.exposition(now))
    (out/'analysis.json').write_text(json.dumps({'schema_version':1,'analysis_at':now,'results':results,'limitations':['No comparable throughput/load experiment','OAI uses 40 MHz RFSIM; srsRAN uses 20 MHz ZMQ','Single harness restoration per architecture is not a reliability estimate','No correlated UE IDs or timestamped registration logs in retained metadata','Historical setup is not current association health']},indent=2)+'\n')
    with (out/'performance.csv').open('w') as f:
        fields=['architecture','wall_seconds','peak_memory_bytes','whole_run_cpu_seconds','harness_fault_to_ping_completion_seconds'];w=csv.DictWriter(f,fieldnames=fields);w.writeheader();w.writerows({k:r[k] for k in fields} for r in results)
    with (out/'procedures.csv').open('w') as f:
        fields=['architecture','phase','procedure','status','seconds','reason'];w=csv.DictWriter(f,fieldnames=fields);w.writeheader()
        for r in results:
            for phase,measurements in r['procedure_measurements'].items():
                for proc,m in measurements.items():w.writerow({'architecture':r['architecture'],'phase':phase,'procedure':proc,**{k:m[k] for k in ('status','seconds','reason')}})
    return results


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--manifest',required=True);parser.add_argument('--output',required=True);args=parser.parse_args()
    path=Path(args.manifest)
    if path.stat().st_size>65536:raise ValueError('Manifest bound')
    results=analyze(json.loads(path.read_text()),args.output,time.time());print(json.dumps({'architectures':len(results),'scope':'OFFLINE RETAINED NATIVE ANALYSIS','output':args.output}))
if __name__=='__main__':main()
