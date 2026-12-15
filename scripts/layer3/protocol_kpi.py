"""Bounded offline protocol measurements. Never infer current association health.

Decoded packet metadata only; no logs, subscriber fields or network collection.
Multiple transactions without a correlation identifier remain UNKNOWN.
"""
from decimal import Decimal, InvalidOperation
import ipaddress
import math
import re

from .integration_qualification import ARCHITECTURES

PROCEDURES = ('ngap_setup','f1_setup','rrc_establishment','nas_authentication',
              'registration','pdu_establishment','pfcp_establishment',
              'user_plane_interruption','fault_detection','recovery',
              'registration_restoration','pdu_restoration','gtpu_restoration')
PHASES = ('initial','restored')
BUCKETS = (.001,.01,.1,1.,10.,60.)


def timestamp_ns(value):
    # Packet epochs are decimal seconds. Do not lose nanoseconds through float.
    if not isinstance(value,str) or not re.fullmatch(r'[0-9]{1,12}(?:\.[0-9]{1,9})?',value):
        raise ValueError('Exact decimal epoch timestamp required')
    try:v=Decimal(value)*1000000000
    except InvalidOperation:raise ValueError('Invalid timestamp') from None
    return int(v)


def latency(events, procedure, *, complete=True):
    """One explicit opaque operation per exact workload/incarnation/peer scope.

    Normalized callers supply clock-domain and workload binding. No raw
    subscriber identity is required or retained. Missing failures are UNKNOWN.
    """
    if procedure not in PROCEDURES:raise ValueError('Unsupported procedure')
    if not isinstance(events,list) or len(events)>20000:raise ValueError('Event bound')
    unknown=lambda why:{'status':'UNKNOWN','seconds':None,'reason':why}
    if complete is not True:return unknown('incomplete capture')
    selected=[e for e in events if e.get('procedure')==procedure]
    if not selected:return unknown('missing evidence')
    if any(e.get('outcome')=='failure' for e in selected):return unknown('explicit failure or contradictory evidence')
    keys=('workload','incarnation','peer','operation','clock_domain')
    if any(not all(isinstance(e.get(k),str) and 0<len(e[k])<=128 for k in keys) for e in selected):
        return unknown('missing identity or clock binding')
    if len({tuple(e[k] for k in keys) for e in selected})!=1:return unknown('ambiguous operations or replaced identities')
    if any(type(e.get('at_ns')) is not int or e['at_ns']<0 or
           e.get('stage') not in ('start','end') or e.get('outcome') not in ('request','success')
           for e in selected):return unknown('invalid event boundary')
    selected=list({(e.get('stage'),e.get('at_ns'),e.get('outcome')):e for e in selected}.values())
    starts=[e for e in selected if e.get('stage')=='start'];ends=[e for e in selected if e.get('stage')=='end' and e.get('outcome')=='success']
    if len(starts)!=1 or len(ends)!=1 or len(selected)!=2:return unknown('missing or ambiguous transaction boundaries')
    a,b=starts[0].get('at_ns'),ends[0].get('at_ns')
    if type(a) is not int or type(b) is not int or min(a,b)<0 or b<a:return unknown('invalid or reversed timestamps')
    if b-a>60000000000:return unknown('exceeds reviewed 60-second procedure window')
    return {'status':'MEASURED','seconds':(b-a)/1e9,'reason':'explicit matched transaction','observed_at_ns':b}


def packet_measurements(rows, *, complete, binding):
    """Limited capture adapter: unique NG/F1 setup or PFCP pair, reversed IPs.

    No UE correlation fields survive the retained decoder, so RRC/NAS/PDU
    latencies deliberately stay UNKNOWN. A single pair is required per protocol;
    retransmissions, multiple peers or unknown completeness are not guessed.
    Binding comes from a checksum-verified architecture receipt, not address text.
    """
    if not isinstance(rows,list) or len(rows)>20000:raise ValueError('Packet bound')
    if not isinstance(binding,str) or not re.fullmatch('[0-9a-f]{64}',binding):raise ValueError('Verified receipt identity required')
    definitions={
      'ngap_setup':('ngap.procedureCode','21','ngap.initiatingMessage_element','ngap.successfulOutcome_element','ngap.unsuccessfulOutcome_element'),
      'f1_setup':('f1ap.procedureCode','1','f1ap.initiatingMessage_element','f1ap.successfulOutcome_element','f1ap.unsuccessfulOutcome_element'),
      'pfcp_establishment':('pfcp.msg_type','50',None,None,None)}
    out={p:{'status':'UNKNOWN','seconds':None,'reason':'correlated timestamped evidence unavailable'} for p in PROCEDURES}
    def has(r,k,v):return v in str(r.get(k,'')).split(',')
    for proc,(field,code,begin,end,fail) in definitions.items():
        starts=[];ends=[];failed=False
        for r in rows:
            if proc=='pfcp_establishment':
                a=has(r,field,'50');b=has(r,field,'51') and has(r,'pfcp.cause','1')
                failed|=has(r,field,'51') and not has(r,'pfcp.cause','1')
            else:
                a=has(r,field,code) and has(r,begin,'1');b=has(r,field,code) and has(r,end,'1')
                failed|=has(r,field,code) and has(r,fail,'1')
            if a:starts.append(r)
            if b:ends.append(r)
        if failed or len(starts)!=1 or len(ends)!=1:
            out[proc]['reason']='failed, missing or ambiguous packet transaction';continue
        a,b=starts[0],ends[0]
        try:
            src=str(ipaddress.ip_address(a.get('ip.src','')));dst=str(ipaddress.ip_address(a.get('ip.dst','')))
            if src!=b.get('ip.dst') or dst!=b.get('ip.src') or src==dst:raise ValueError('Peer mismatch')
            events=[{'procedure':proc,'stage':stage,'outcome':outcome,'at_ns':timestamp_ns(r['frame.time_epoch']),
                     'workload':binding,'incarnation':binding,'peer':binding,'operation':proc,'clock_domain':'one_packet_capture'}
                    for r,stage,outcome in ((a,'start','request'),(b,'end','success'))]
            out[proc]=latency(events,proc,complete=complete)
        except (ValueError,KeyError):out[proc]['reason']='invalid timestamp or peer mapping'
    return out


class Ledger:
    """Existing assurance Store, in a NEW offline journal only. No live DB opening.

    Bounded durable deduplication makes exported histogram counters monotonic
    across repeated imports/restarts. Never install this on the live journal.
    """
    def __init__(self,store):self.store=store
    def ingest(self,architecture,phase,receipt_sha256,measurements):
        if architecture not in ARCHITECTURES or phase not in PHASES:raise ValueError('Unreviewed labels')
        if not isinstance(receipt_sha256,str) or not re.fullmatch('[0-9a-f]{64}',receipt_sha256):raise ValueError('Receipt identity')
        if set(measurements)!=set(PROCEDURES):raise ValueError('Incomplete measurement schema')
        safe={}
        for proc,m in measurements.items():
            status=m.get('status');seconds=m.get('seconds');at=m.get('observed_at_ns')
            if status not in ('MEASURED','UNKNOWN'):raise ValueError('Measurement status')
            if status=='MEASURED':
                if type(seconds) not in (int,float) or not math.isfinite(seconds) or not 0<=seconds<=60 or type(at) is not int or at<0:raise ValueError('Invalid measured value')
                safe[proc]={'status':status,'seconds':seconds,'observed_at_ns':at}
            else:
                if seconds is not None:raise ValueError('Unknown is not zero')
                safe[proc]={'status':'UNKNOWN','seconds':None}
        key=architecture+':'+phase+':'+receipt_sha256;value={'architecture':architecture,'phase':phase,'measurements':safe}
        with self.store.transaction() as db:
            old=self.store.get(db,'protocol_kpi',key)
            if old is not None:
                if old!=value:raise ValueError('Receipt redefinition')
                return False
            if len(self.store.all(db,'protocol_kpi'))>=256:raise ValueError('Ledger bound; archive before further imports')
            self.store.put(db,'protocol_kpi',key,value)
            self.store.record(db,time_for_audit(safe),'protocol_kpi_import',key,{'architecture':architecture,'phase':phase,'receipt_sha256':receipt_sha256})
        return True
    def exposition(self,now,max_age=120):
        if type(now) not in (int,float) or not math.isfinite(now) or now<0 or type(max_age) not in (int,float) or not math.isfinite(max_age) or not 0<max_age<=86400:raise ValueError('Freshness bounds')
        with self.store.read() as db:rows=self.store.all(db,'protocol_kpi')
        out=['# HELP l3_protocol_native_duration_seconds Matched retained-native procedure latency; not live service health.', '# TYPE l3_protocol_native_duration_seconds histogram',
             '# HELP l3_protocol_evidence_available Whether a matched retained measurement exists.', '# TYPE l3_protocol_evidence_available gauge',
             '# HELP l3_protocol_evidence_fresh Whether the newest matched measurement is within the freshness window.', '# TYPE l3_protocol_evidence_fresh gauge',
             '# HELP l3_protocol_evidence_timestamp_seconds Latest matched retained evidence timestamp.', '# TYPE l3_protocol_evidence_timestamp_seconds gauge']
        for arch in ARCHITECTURES:
            for phase in PHASES:
                for proc in PROCEDURES:
                    label=f'architecture="{arch}",phase="{phase}",procedure="{proc}",provenance="retained_native"'
                    values=[r['measurements'][proc] for r in rows if r['architecture']==arch and r['phase']==phase and r['measurements'][proc]['status']=='MEASURED']
                    out.append(f'l3_protocol_evidence_available{{{label}}} {int(bool(values))}')
                    at=max((v['observed_at_ns']/1e9 for v in values),default=None)
                    out.append(f'l3_protocol_evidence_fresh{{{label}}} {int(at is not None and 0<=now-at<=max_age)}')
                    if at is None:continue
                    out.append(f'l3_protocol_evidence_timestamp_seconds{{{label}}} {at:.9f}')
                    for b in BUCKETS+(float('inf'),):
                        le='+Inf' if math.isinf(b) else str(b)
                        out.append(f'l3_protocol_native_duration_seconds_bucket{{{label},le="{le}"}} {sum(v["seconds"]<=b for v in values)}')
                    out.append(f'l3_protocol_native_duration_seconds_count{{{label}}} {len(values)}')
                    out.append(f'l3_protocol_native_duration_seconds_sum{{{label}}} {sum(v["seconds"] for v in values):.9f}')
        return '\n'.join(out)+'\n'


def time_for_audit(measurements):
    # Source timestamps are evidence, not a fabricated current acquisition time.
    return max((v.get('observed_at_ns',0)/1e9 for v in measurements.values()),default=0)


# Exact names and event boundaries from TS 28.552 V16.9.0 (Release 16).
# No mapping from an arbitrary exporter name or retained packet timing is implied.
PM_COUNTERS = {
    'RM.RegInitReq.SNSSAI':('AMFFunction','5.2.2.1','AMF_RECEIVES_INITIAL_REGISTRATION_REQUEST'),
    'RM.RegInitSucc.SNSSAI':('AMFFunction','5.2.2.2','AMF_SENDS_INITIAL_REGISTRATION_ACCEPT'),
    'SM.PduSessionCreationReq.SNSSAI':('SMFFunction','5.3.1.3','SMF_RECEIVES_CREATE_SM_CONTEXT_REQUEST'),
    'SM.PduSessionCreationSucc.SNSSAI':('SMFFunction','5.3.1.4','SMF_SENDS_SUCCESSFUL_CREATE_SM_CONTEXT_RESPONSE'),
}


def pm_counter_deltas(before, after, *, now, max_age=120):
    """Normalize verified producer counter snapshots, offline only.

    Source-contract verification is an explicit input attestation, not proof of
    exporter correctness. Missing/reset/replaced/ambiguous sources are UNKNOWN.
    A counter window is not a matched request cohort or an outage detector.
    """
    unknown=lambda reason:{'status':'UNKNOWN','measurements':[],'reason':reason}
    if type(now) not in (int,float) or not math.isfinite(now) or now<0 or type(max_age) not in (int,float) or not math.isfinite(max_age) or not 0<max_age<=86400:
        raise ValueError('Invalid PM freshness bounds')
    try:
        snapshots=[]
        for snapshot in (before,after):
            if not isinstance(snapshot,dict) or snapshot.get('contract')!='TS28.552-V16.9.0' or snapshot.get('semantics_verified') is not True or snapshot.get('complete') is not True:
                return unknown('missing or unverified producer contract')
            at=snapshot.get('observed_at')
            if type(at) not in (int,float) or not math.isfinite(at) or not 0<=at<=now:return unknown('invalid snapshot timestamp')
            rows=snapshot.get('counters')
            if not isinstance(rows,list) or not 1<=len(rows)<=256:return unknown('missing or unbounded counters')
            values={};incarnations={}
            for row in rows:
                name=row['measurement'];cls,clause,boundary=PM_COUNTERS[name]
                if row.get('object_class')!=cls or row.get('boundary')!=boundary:return unknown('measurement semantics mismatch')
                # S-NSSAI must remain an exact typed dimension, not a generic label.
                slice_=row['snssai']
                if not isinstance(slice_,dict) or type(slice_.get('sst')) is not int or not 0<=slice_['sst']<=255 or set(slice_)-{'sst','sd'}:
                    return unknown('invalid slice identity')
                sd=slice_.get('sd')
                if sd is not None and (not isinstance(sd,str) or not re.fullmatch('[0-9A-F]{6}',sd)):
                    return unknown('invalid slice differentiator')
                ident=row['object_instance'];incarnation=row['incarnation']
                if any(not isinstance(v,str) or not re.fullmatch('[A-Za-z0-9_.:/=-]{1,200}',v) for v in (ident,incarnation)):
                    return unknown('missing producer identity/incarnation')
                producer=(cls,ident)
                if producer in incarnations and incarnations[producer]!=incarnation:return unknown('inconsistent producer incarnation')
                incarnations[producer]=incarnation
                value=row['value']
                if type(value) is not int or not 0<=value<=2**63-1:return unknown('invalid counter')
                key=(name,ident,incarnation,slice_['sst'],sd)
                if key in values:return unknown('duplicate producer counter')
                values[key]=(value,cls,clause,boundary)
            snapshots.append((at,values))
        (start,old),(end,new)=snapshots
        if end<=start or now-end>max_age:return unknown('stale or unordered window')
        if old.keys()!=new.keys():return unknown('incomplete or replaced producer set')
        out=[]
        for key,(value,cls,clause,boundary) in new.items():
            delta=value-old[key][0]
            if delta<0:return unknown('counter reset without new baseline')
            name,ident,incarnation,sst,sd=key
            out.append({'measurement':name,'object_class':cls,'object_instance':ident,'incarnation':incarnation,
                        'snssai':{'sst':sst,**({'sd':sd} if sd is not None else {})},'value':delta,'unit':'count',
                        'window_start':start,'window_end':end,'specification':'TS28.552-V16.9.0','clause':clause})
        return {'status':'MEASURED','measurements':out,'reason':'verified source contract; matched producer windows'}
    except (KeyError,TypeError,ValueError):return unknown('malformed PM counter evidence')


def pdu_session_success_rate(window, *, expected_smf_instances, snssai):
    """Ratio aligned with TS 28.554 V16.5.0 6.2.5; NOT an exact KPI match.

    The printed baseline names NSI counters absent from the pinned PM version.
    That unresolved NSI mapping is explicit; this is a local creation ratio.

    Requires PM window output with verified boundary definitions. No native
    capture KPI, generic failure-rate series or absent source is substituted.
    Live source semantics and network-slice membership remain unqualified.
    """
    unknown=lambda why:{'status':'UNKNOWN','value':None,'unit':'percent','reason':why}
    if not isinstance(window,dict) or window.get('status')!='MEASURED':return unknown('no verified PM window')
    if not isinstance(expected_smf_instances,(list,tuple)) or not 1<=len(expected_smf_instances)<=128 or any(not isinstance(v,str) for v in expected_smf_instances) or len(set(expected_smf_instances))!=len(expected_smf_instances):
        return unknown('explicit unique SMF membership required')
    rows=window.get('measurements',[])
    if not isinstance(rows,list) or not 1<=len(rows)<=256:return unknown('missing PM measurements')
    totals={};times=set();incarnations={}
    for row in rows:
        if not isinstance(row,dict):return unknown('invalid PM row')
        if row.get('measurement') not in ('SM.PduSessionCreationReq.SNSSAI','SM.PduSessionCreationSucc.SNSSAI'):continue
        if row.get('snssai')!=snssai or row.get('object_instance') not in expected_smf_instances:return unknown('unexpected slice or SMF membership')
        name=row['measurement'];key=(row['object_instance'],name)
        incarnation=row.get('incarnation')
        if not isinstance(incarnation,str) or not incarnation:return unknown('missing SMF incarnation')
        if key[0] in incarnations and incarnations[key[0]]!=incarnation:return unknown('conflicting SMF incarnation')
        incarnations[key[0]]=incarnation
        if key in totals:return unknown('duplicate SMF measurement')
        if row.get('specification')!='TS28.552-V16.9.0' or row.get('clause')!=PM_COUNTERS[name][1] or row.get('object_class')!='SMFFunction' or row.get('unit')!='count':return unknown('unverified PM definition')
        value=row.get('value');start=row.get('window_start');end=row.get('window_end')
        if type(value) is not int or not 0<=value<=2**63-1 or any(type(v) not in (int,float) or not math.isfinite(v) for v in (start,end)) or not 0<=start<end:return unknown('invalid PM count/window')
        totals[key]=value;times.add((start,end))
    if len(times)!=1 or len(totals)!=2*len(expected_smf_instances):return unknown('missing or inconsistent SMF windows')
    attempted=sum(v for (nf,name),v in totals.items() if name=='SM.PduSessionCreationReq.SNSSAI')
    successful=sum(v for (nf,name),v in totals.items() if name=='SM.PduSessionCreationSucc.SNSSAI')
    if attempted==0:return unknown('zero denominator')
    if successful>attempted:return unknown('cross-window outcomes require reconciliation')
    return {'status':'MEASURED','value':100*successful/attempted,'unit':'percent',
            'formula_alignment':'TS28.554-V16.5.0 6.2.5','standardized_definition_match':False,
            'definition_status':'ALIGNED_PENDING_NSI_MAPPING',
            'scope':'EXPLICIT_SMF_SET_AND_SNSSAI','source_validation':'INPUT_CONTRACT_ONLY_NOT_LIVE_QUALIFIED'}
