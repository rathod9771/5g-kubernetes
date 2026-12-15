"""Verify pinned historical CI receipts; no live collection or execution authority."""
import hashlib,json,math
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
FILE=ROOT/'docs/layer3/l3-r41-five-native-receipts-20261215.json'
PINS={
 'du':(49454450726,16840942047,'2f3f87b4795f32458ee48a3ec64d189396458b63a9c453247e389d5a5fe3a588','du_failure','DU_CRASH_LOOP','INVESTIGATE_DU_CRASH_LOOP'),
 'cu':(49454450735,16841995031,'38fbd8ec76432266373894dde5247db06b1f1b559add869f29f9704bb793eaba','cu_failure','CU_CRASH_LOOP','INVESTIGATE_CU_CRASH_LOOP'),
 'f1':(49454450758,16841260690,'64dcaf2ce5c31597b35811ff3927269796387fa77f7255ab6c4f88635e93d552','f1_loss','F1_SERVICE_TARGET_MISMATCH','INVESTIGATE_F1_SERVICE_TARGET_NO_RESTORE'),
 'ngap':(49454451257,16840249758,'9bf3710c1a7c71bb41d7e517752a215a0e4e2d8cd9e49448f7e3d9353ca46b90','ngap_loss','NGAP_SERVICE_TARGET_MISMATCH','INVESTIGATE_NGAP_SERVICE_TARGET_NO_RESTORE'),
 'amf':(49460110481,16842768694,'3060812a2b6e8f54bdaf7f3e801fdfe1508f63b0010f1f8a2eb63f05f9129df2','amf_unavailable','AMF_PROCESS_UNAVAILABLE','ESCALATE_PROTECTED_CORE_NO_RESTORE')}
SOURCE='3e14d11e29a5907343cac0e769fd8f3c3c9950af'
AMF_SOURCE='aa039e94c46e4d30340efa1758d11c05768307a1'
MANIFEST='a40adee44501f675803f58d40b16214fb7e429f42b00eb66d1bd6ff5d3c6f9c9'
def gate(x,reason):
    if not x:raise ValueError(reason)
def setup(x):
    return all(type(x.get(k)) is int and x[k]>0 for k in ('request_frames','response_frames')) and type(x.get('failure_frames')) is int and x['failure_frames']==0

def verify(bundle):
    gate(isinstance(bundle,dict) and set(bundle)==set(PINS),'FIVE_RECEIPT_INVENTORY')
    rows=[]
    for role,(run,aid,digest,scenario,cause,action) in PINS.items():
        item=bundle[role];raw=item['raw_json'];gate(isinstance(raw,str) and len(raw)<65536,'RECEIPT_SIZE')
        gate((item['run_id'],item['artifact_id'],item['sha256'])==(run,aid,digest) and hashlib.sha256(raw.encode()).hexdigest()==digest,'RECEIPT_PIN:'+role)
        r=json.loads(raw);d=r['planner_decision'];s=d['safety_review'];p=r['fault_persistence_seconds']
        gate(r['source_sha']==item['source_sha']==(AMF_SOURCE if role=='amf' else SOURCE) and r['planner_source_manifest_sha256']==MANIFEST,'SOURCE_PIN:'+role)
        gate(r['status'].endswith('_PASS') and r['scenario']==d['scenario']==scenario and d['candidate_cause']==cause and d['proposed_action']==action,'DECISION:'+role)
        gate(type(p) in (int,float) and math.isfinite(p) and p>=60,'PERSISTENCE:'+role)
        gate(r['production_execution_eligible'] is False and r['current_dell_incident_qualified'] is False and r['recovery_executor']=='DISABLED' and s['execution_allowed'] is False and d['root_cause_confirmed'] is False,'SAFETY:'+role)
        gate(set(r['baseline'])=={'f1ap','ngap'} and all(setup(x) for x in r['baseline'].values()),'BASELINE:'+role)
        restored={'f1ap':r['restored_f1ap']} if role in ('du','f1') else r['restored']
        gate(set(restored)==({'f1ap'} if role in ('du','f1') else {'f1ap','ngap'}) and all(setup(x) for x in restored.values()),'RESTORE:'+role)
        restart={'du':'new_du_restart_count','cu':'new_cu_du_restart_counts','f1':'restored_du_restart_count','ngap':'restored_cu_du_restart_counts','amf':'new_amf_cu_du_restart_counts'}[role]
        value=r[restart];counts=value if isinstance(value,list) else [value]
        gate(len(counts)==({'du':1,'cu':2,'f1':1,'ngap':2,'amf':3}[role]) and all(type(x) is int and x==0 for x in counts),'RESTART:'+role)
        continuity={'du':'core_cu_continuity','cu':'core_continuity','f1':'cu_core_ngap_continuity','ngap':'nrf_amf_runtime_continuity','amf':'nrf_runtime_continuity'}[role]
        gate(r[continuity] is True and r['rollback'].endswith('NOT_EXECUTOR'),'SUPERVISION:'+role)
        if role in ('f1','ngap'):gate(r['native_init_frames_to_mismapped_backend']>0 and r['setup_failure_authenticated'] is False and d['protocol_status']=='UNKNOWN','TRANSPORT:'+role)
        if role=='amf':gate(s['protected_or_unknown_service'] is True and r['adapter_sha256']=='61d91e7ef3cbdecbcf67655da2592d50d91d6d5288afbab789a0ddca483130bf','AMF_PROTECTION')
        rows.append({'scenario':scenario,'run_id':run,'artifact_id':aid,'persistence_seconds':p,'candidate_cause':cause,'recommendation':action,'restored_interfaces':sorted(restored),'execution_allowed':False})
    return {'status':'FIVE_NATIVE_HISTORICAL_RECEIPTS_PASS','native_scenario_count':len(rows),'selected_fault_mechanisms_only':True,'receipts':rows,'current_dell_incident_qualified':False,'full_ue_service_restoration_qualified':False,'authenticated_setup_rejection_qualified':False,'production_recovery_qualified':False,'recovery_executor':'DISABLED'}
def main():
    print(json.dumps(verify(json.loads(FILE.read_text())),indent=2));return 0
if __name__=='__main__':raise SystemExit(main())
