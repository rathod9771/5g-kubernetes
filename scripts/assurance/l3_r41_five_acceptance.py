"""Historical native CI restoration acceptance for the existing five families.
No current incident authentication, no workload or journal writes, no executor.
The exact downloaded receipts are pinned; a digest is not a signature or raw PCAP proof.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
from . import l3_r41_five_recovery as five

PINS = {'cu': {'artifact_id': 16485402772,
        'receipt_sha256': 'a561788212a7d1d0d3f2c164a93a3a83c2074ea7c9d0d9b0f2486be58861ca6a',
        'run_id': 48708107426,
        'source_sha': '07343bfd517a3d2dbd351bab89a19c482aab35c5'},
 'du': {'artifact_id': 16484034541,
        'receipt_sha256': 'ba1820e1c057014c70f37b131bc54796c570657db91992e2c253e8e8a892cbfa',
        'run_id': 48704753456,
        'source_sha': '85100f745fc02d7e9ddab614953295d6dc76814e'},
 'signaling': {'artifact_id': 16492207993,
               'receipt_sha256': '8be4e06e759b44fcca65403ef8866cc51691ddc5782b3ecee269cb57e788d042',
               'run_id': 48723369598,
               'source_sha': '0aa07053eb7da12a51ff0e736028ea66963f23a2'}}
DEFAULT = Path(__file__).resolve().parents[2] / 'docs/layer3/l3-r41-five-native-receipts-20261214.json'

def require(ok, code):
    if not ok: raise ValueError(code)

def hexhash(v):
    return isinstance(v,str) and re.fullmatch(r'[0-9a-f]{64}',v) is not None

def exchange(req,resp):
    require(isinstance(req,list) and isinstance(resp,list) and len(req)==len(resp)==1, 'AMBIGUOUS_WIRE_FRAMES')
    require(type(req[0]) is int and type(resp[0]) is int and 0<req[0]<resp[0], 'WIRE_ORDER')

def traffic(r):
    for phase in ('baseline','restored'):
        p=r[phase]; counts=p['G_PDU_counts']; names={'f1u_ul','f1u_dl','ngu_ul','ngu_dl'}
        require(set(counts)==names and all(type(v) is int and v>0 for v in counts.values()), 'BIDIRECTIONAL_FORWARDING_MISSING')
        require(hexhash(p['pcap_sha256']), 'CAPTURE_DIGEST')
        icmp=r[phase+'_icmp']; require(isinstance(icmp,list) and len(icmp)==2 and all(type(x) is int and x>0 for x in icmp) and icmp[0]==icmp[1], 'ICMP_INCOMPLETE')
    require(r['baseline']['pcap_sha256']!=r['restored']['pcap_sha256'],'CAPTURE_REUSED')

def check_record(key,r):
    require(r['source_sha']==PINS[key]['source_sha'] and r['production_decision']=='NO_GO','SOURCE_OR_PRODUCTION_SCOPE')
    if key=='signaling':
        require(r['status']=='SRSRAN_KUBERNETES_NGAP_F1AP_WIRE_PASS' and r['no_container_restarts'] is True and r['cleanup'] is True and hexhash(r['capture_sha256']), 'SIGNALING_SCOPE')
        for proto in ('ngap','f1ap'):
            p=r['wire_frames'][proto]; exchange(p['request'],p['response']); require(p['failure']==[],'SIGNALING_FAILURE_PRESENT')
        return
    require(r['scenario']=='oran-srsran' and r['autonomous_recovery'] is False and r['fresh_du_container'] is True and r['fresh_ue_container'] is True and r['fresh_NAS_PDU'] is True, 'REPLACEMENT_SCOPE')
    if key=='du':
        require(r['status']=='SUPERVISED_DU_UE_REPLACEMENT_RUNTIME_PASS' and r['core_cu_mongo_continuity'] is True and hexhash(r['f1_capture_sha256']), 'DU_SCOPE')
        exchange(r['fresh_F1_setup_request_frames'],r['fresh_F1_setup_response_frames'])
    elif key=='cu':
        require(r['status']=='SUPERVISED_CU_DU_UE_REPLACEMENT_RUNTIME_PASS' and r['fresh_cu_container'] is True and r['core_mongo_continuity'] is True and hexhash(r['setup_capture_sha256']), 'CU_SCOPE')
        for proto in ('ngap','f1ap'):
            p=r['fresh_setup_wire'][proto]; exchange(p['request'],p['response'])
    traffic(r)

def evaluate(bundle):
    require(isinstance(bundle,dict) and set(bundle)==set(PINS),'BUNDLE_SCOPE')
    for key,raw in bundle.items():
        require(isinstance(raw,str) and len(raw)<=65536,'RECEIPT_BOUND')
        require(hashlib.sha256(raw.encode()).hexdigest()==PINS[key]['receipt_sha256'],'RECEIPT_DIGEST_MISMATCH')
        check_record(key,json.loads(raw))
    support={
        'du_failure':('du','F1AP_AND_CELL_SERVICE_RESTORED'),
        'cu_failure':('cu','F1AP_AND_NGAP_SERVICE_RESTORED'),
    }
    rows=[]
    for scenario,criteria in five.VERIFY.items():
        partial=support.get(scenario)
        rows.append({'scenario':scenario,
            'historical_support_for_requirement':partial[1] if partial else None,
            'historical_supervised_replacement_run_id':PINS[partial[0]]['run_id'] if partial else None,
            'historical_signaling_baseline_run_id':PINS['signaling']['run_id'] if scenario in ('f1_loss','ngap_loss') else None,
            'current_incident_restoration_requirements':list(criteria),
            'current_incident_verified':False,'planner_selected_and_executed_action_verified':False,
            'native_fault_cause_qualified':False,'completion':'PENDING_CURRENT_INCIDENT_QUALIFICATION'})
    return {'schema':'l3-r41-five-native-acceptance-v1','origin':'PINNED_HISTORICAL_CI_RECEIPTS',
            'receipt_count':len(PINS),'historical_supervised_replacement_support_count':len(support),
            'historical_signaling_baseline_count':2,'scenario_count':len(rows),'other_scenarios_deferred':18,
            'fully_qualified_current_incident_scenarios':0,'current_f1ap_ngap_outcomes':'NOT_AUTHENTICATED',
            'raw_packet_capture_revalidated':False,'recovery_executor':'DISABLED','production_execution_eligible':False,
            'journal_writes':0,'kubernetes_mutations':0,'scenarios':rows}

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--verify-historical',action='store_true',required=True);a=p.parse_args()
    try:
        require(DEFAULT.is_file() and not DEFAULT.is_symlink() and DEFAULT.stat().st_size<=200000,'BUNDLE_PATH_OR_SIZE')
        result=evaluate(json.loads(DEFAULT.read_text()))
    except (ValueError,KeyError,TypeError,OSError) as exc:
        print(json.dumps({'status':'BLOCKED_RECEIPT_VALIDATION','error_class':type(exc).__name__,'recovery_executor':'DISABLED'}));return 2
    print(json.dumps(result,indent=2,sort_keys=True));return 0

if __name__=='__main__':raise SystemExit(main())
