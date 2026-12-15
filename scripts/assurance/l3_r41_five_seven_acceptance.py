"""Verify archived native CI evidence. Never treat historical packets as live.
Only the embedded receipts/metadata are read. No collector, journal or executor.
"""
import hashlib,json
from pathlib import Path
from . import l3_r41_five_wire_v2 as wire

ROOT=Path(__file__).resolve().parents[2]
EVIDENCE=ROOT/'docs/layer3/l3-r41-seven-native-acceptance-20261215.json'
EXPECTED={49469028336:('du_failure','cu_failure','f1_loss','ngap_loss'),49480719108:('amf_unavailable',),49505469665:('f1_setup_reject','ngap_setup_reject')}

def sha(raw):return hashlib.sha256(raw).hexdigest()

def check(ok,code):
    if not ok:raise ValueError(code)

def verify(path=EVIDENCE):
    record=json.loads(Path(path).read_text());check(record['schema']=='r41-seven-native-archive-replay-v1','ARCHIVE_SCHEMA')
    check(record['decoder_sha256']==sha(Path(wire.__file__).read_bytes()),'DECODER_DRIFT')
    check(len(record['archives'])==3 and {a['run_id'] for a in record['archives']}==set(EXPECTED),'RUN_INVENTORY')
    phases={}
    for a in record['archives']:
        raw=a['receipt_raw'].encode();check(sha(raw)==a['receipt_sha256'],'RECEIPT_HASH');r=json.loads(raw)
        check(r['source_sha']==a['commit'] and r['recovery_executor']=='DISABLED' and r['real_operator_approval'] is False and r['production_execution_eligible'] is False,'RECEIPT_SCOPE')
        check(set(r['phases'])==set(EXPECTED[a['run_id']]),'PHASE_INVENTORY')
        for name,p in r['phases'].items():
            q=p['restoration'];check(name not in phases and p['status']=='PASS','PHASE_STATUS')
            check(all(q[k] is True for k in ('fresh_ue_registration','fresh_pdu_session','ue_tun_ipv4','unchanged_peer_runtime')) and q['icmp']==[4,4] and set(q['G_PDU_counts'])=={'f1u_ul','f1u_dl','ngu_ul','ngu_dl'} and all(type(x) is int and x>0 for x in q['G_PDU_counts'].values()),'RESTORATION_EVIDENCE')
            phases[name]=p
    check(phases['du_failure']['fault_evidence']['isolated_execution_status']=='VERIFIED' and phases['du_failure']['fault_evidence']['replay_blocked'] is True and phases['du_failure']['fault_evidence']['production_validator_blocked'] is True,'ISOLATED_APPROVAL')
    result={}
    for proto,count in [('f1ap',2),('ngap',3)]:
        c=record['captures'][proto];x=c['context'];raw=c['metadata'].encode();check(sha(raw)==x['metadata_sha256'],'WIRE_METADATA_HASH')
        header,*rows=c['metadata'].splitlines();check(tuple(header.split('\t'))==wire.FIELDS,'WIRE_HEADER')
        d=wire.decode(rows,proto,x['client'],x['server'],start=x['start'],end=x['end'])
        check(d==x['decoder'] and wire.expected_rejection(proto,d) and len(d['qualified_rejections'])==count,'ARCHIVE_WIRE_REPLAY')
        p=phases['f1_setup_reject' if proto=='f1ap' else 'ngap_setup_reject']['fault_evidence'];check(p['rejections']==d['qualified_rejections'] and p['metadata_sha256']==x['metadata_sha256'] and p['capture_sha256']==x['capture_sha256'] and p['cryptographic_peer_authentication'] is False,'WIRE_RECEIPT_BINDING')
        result[proto]={'correlated_rejections':count,'cause':d['qualified_rejections'][0]['cause_label'],'time_to_wait_seconds':d['qualified_rejections'][0]['time_to_wait_seconds']}
    return {'status':'SEVEN_NATIVE_HISTORICAL_PHASES_PASS','native_phase_count':len(phases),'five_family_ue_restoration':True,'isolated_du_approval_execution':True,'wire_replay':result,'current_dell_incident_qualified':False,'cryptographic_peer_authentication':False,'production_execution_eligible':False,'recovery_executor':'DISABLED'}

if __name__=='__main__':print(json.dumps(verify(),indent=2,sort_keys=True))
