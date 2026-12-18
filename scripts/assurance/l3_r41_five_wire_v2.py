"""Bounded, wire-correlated Setup rejection metadata. No executor.
Only a trusted local capture lifecycle establishes collection provenance. This
parser alone does not authenticate a file or cryptographically identify peers.
"""
import ipaddress,math
from collections import defaultdict

FIELDS=('frame.number','frame.time_epoch','ip.src','ip.dst','sctp.srcport','sctp.dstport',
        'sctp.verification_tag','sctp.chunk_type','sctp.init_initiate_tag','sctp.initack_initiate_tag','sctp.data_payload_proto_id','sctp.data_tsn_raw',
        'f1ap.F1SetupRequest_element','f1ap.F1SetupResponse_element','f1ap.F1SetupFailure_element',
        'ngap.NGSetupRequest_element','ngap.NGSetupResponse_element','ngap.NGSetupFailure_element',
        'f1ap.TransactionID','f1ap.Cause','f1ap.radioNetwork','f1ap.transport','f1ap.protocol','f1ap.misc','f1ap.TimeToWait',
        'ngap.Cause','ngap.radioNetwork','ngap.transport','ngap.protocol','ngap.misc','ngap.nas','ngap.TimeToWait')
GROUPS=('radioNetwork','transport','protocol','misc')
WAIT=(1,2,5,10,20,60)
# Restricted, reviewed Cause values; never reinterpret unknown enumerations.
CAUSE={('f1ap','radioNetwork',11):'cell-not-available',('f1ap','radioNetwork',17):'plmn-not-served-by-the-gnb-cu',('f1ap','transport',0):'transport-resource-unavailable',('f1ap','protocol',3):'message-not-compatible-with-receiver-state',('f1ap','protocol',4):'semantic-error',('f1ap','misc',0):'control-processing-overload',('f1ap','misc',2):'hardware-failure',('ngap','transport',0):'transport-resource-unavailable',('ngap','protocol',4):'semantic-error',('ngap','misc',0):'control-processing-overload',('ngap','misc',2):'hardware-failure',('ngap','misc',4):'unknown-plmn-or-snpn'}

def num(x,limit=2**32-1):
    if not isinstance(x,str) or not 1<=len(x)<=20 or ',' in x:raise ValueError('WIRE_NUMERIC_FIELD')
    if x.startswith(('0x','0X')):v=int(x,16)
    elif x.isascii() and x.isdecimal():v=int(x,10)
    else:raise ValueError('WIRE_NUMERIC_FIELD')
    if not 0<=v<=limit:raise ValueError('WIRE_NUMERIC_BOUND')
    return v

def expected_rejection(protocol,result):
    allowed={'f1ap':{('radioNetwork',17),('protocol',3)},'ngap':{('misc',4)}}
    rows=result.get('qualified_rejections',[])
    return bool(protocol in allowed and rows and all((r['cause_group'],r['cause_value']) in allowed[protocol] for r in rows))

def field_args():return ['-T','fields','-E','occurrence=a','-E','aggregator=,',*[p for f in FIELDS for p in ('-e',f)]]

def decode(lines,protocol,client,server,*,start,end):
    """Require INIT/INIT-ACK tags, reciprocal tuple, PPID, ordering and F1 TID.
    Deduplicate any-interface copies and retransmissions by semantic chunk identity.
    Ambiguous distinct Setup exchanges on an association are not promoted.
    """
    if protocol not in ('f1ap','ngap') or not isinstance(lines,list) or len(lines)>4000:raise ValueError('WIRE_SCOPE')
    client,server=(str(ipaddress.IPv4Address(x)) for x in (client,server))
    if client==server or not all(type(x) in (int,float) and math.isfinite(x) for x in (start,end)) or not 0<=end-start<=300:raise ValueError('WIRE_WINDOW')
    port,ppid=(38472,62) if protocol=='f1ap' else (38412,60)
    prefix='F1' if protocol=='f1ap' else 'NG';markers=[protocol+'.'+prefix+'Setup'+x+'_element' for x in ('Request','Response','Failure')]
    rows=[];seen=set();invalid=0
    for line in lines:
        if not isinstance(line,str) or len(line)>4096:raise ValueError('WIRE_ROW_BOUND')
        parts=line.rstrip('\r\n').split('\t')
        if len(parts)!=len(FIELDS):raise ValueError('WIRE_ROW_FIELDS')
        d=dict(zip(FIELDS,parts))
        direction='client' if (d['ip.src'],d['ip.dst'])==(client,server) else 'server' if (d['ip.src'],d['ip.dst'])==(server,client) else None
        if direction is None:continue
        try:
            t=float(d['frame.time_epoch']);sp=num(d['sctp.srcport'],65535);dp=num(d['sctp.dstport'],65535)
            tag=num(d['sctp.verification_tag']); frame=num(d['frame.number'])
            if not math.isfinite(t) or not start<=t<=end or not sp or not dp or (dp if direction=='client' else sp)!=port:continue
            cp=sp if direction=='client' else dp;chunks=[num(x,255) for x in d['sctp.chunk_type'].split(',')]
            if 1 in chunks or 2 in chunks:
                if len(chunks)!=1:raise ValueError('WIRE_INIT_BUNDLED')
                kind='init' if chunks==[1] else 'ack'
                field='sctp.init_initiate_tag' if kind=='init' else 'sctp.initack_initiate_tag'
                other='sctp.initack_initiate_tag' if kind=='init' else 'sctp.init_initiate_tag'
                if d[other]:raise ValueError('WIRE_INIT_TAG_FIELD_AMBIGUOUS')
                init=num(d[field])
                if init==0 or (kind=='init' and (direction!='client' or tag!=0)) or (kind=='ack' and (direction!='server' or tag==0)):raise ValueError('WIRE_INIT_DIRECTION')
                key=(kind,cp,tag,init)
                row=(kind,cp,tag,init,t,frame,None,None,None,None)
            else:
                labels=[i for i,k in enumerate(markers) if d[k]]
                if not labels:continue
                if len(labels)!=1 or 0 not in chunks or num(d['sctp.data_payload_proto_id'])!=ppid or tag==0:raise ValueError('WIRE_PDU_AMBIGUOUS')
                kind=('request','success','failure')[labels[0]]
                if direction!=('client' if kind=='request' else 'server'):raise ValueError('WIRE_PDU_DIRECTION')
                tsn=num(d['sctp.data_tsn_raw']);tid=num(d['f1ap.TransactionID'],255) if protocol=='f1ap' else None
                cause=None;wait=None
                if kind=='failure':
                    groups=GROUPS+(('nas',) if protocol=='ngap' else ())
                    present=[(g,num(d[protocol+'.'+g],255)) for g in groups if d[protocol+'.'+g]]
                    if len(present)!=1:raise ValueError('WIRE_CAUSE_AMBIGUOUS')
                    cause=present[0]
                    choice=('radioNetwork','transport','protocol','misc') if protocol=='f1ap' else ('radioNetwork','transport','nas','protocol','misc')
                    if num(d[protocol+'.Cause'],len(choice)-1)!=choice.index(cause[0]):raise ValueError('WIRE_CAUSE_CHOICE_MISMATCH')
                    w=d[protocol+'.TimeToWait'];wait=WAIT[num(w,5)] if w else None
                key=(kind,cp,tag,tsn,tid,cause,wait)
                row=(kind,cp,tag,tsn,t,frame,tid,cause,wait,direction)
            if key not in seen:seen.add(key);rows.append(row)
        except (ValueError,OverflowError):invalid+=1
    # Reject malformed in-scope Setup/handshake data rather than selecting a convenient pair.
    if invalid:return {'status':'WIRE_INCONCLUSIVE','reason':'MALFORMED_OR_AMBIGUOUS_IN_SCOPE_ROWS','qualified_rejections':[]}
    results=[]
    for init in [x for x in rows if x[0]=='init']:
        _,cp,_,ctag,at,_,*_=init
        acks=[r for r in rows if r[0]=='ack' and r[1]==cp and r[2]==ctag and at<r[4]<=at+30]
        if len(acks)!=1:continue
        ack=acks[0];stag=ack[3]
        requests=[r for r in rows if r[0]=='request' and r[1]==cp and r[2]==stag and ack[4]<r[4]<=ack[4]+30]
        failures=[r for r in rows if r[0]=='failure' and r[1]==cp and r[2]==ctag and ack[4]<r[4]<=ack[4]+60]
        successes=[r for r in rows if r[0]=='success' and r[1]==cp and r[2]==ctag and ack[4]<r[4]<=ack[4]+60]
        if len(requests)!=1 or len(failures)!=1 or successes:continue
        req,fail=requests[0],failures[0]
        if not 0<fail[4]-req[4]<=30 or req[6]!=fail[6]:continue
        group,value=fail[7];label=CAUSE.get((protocol,group,value))
        if label is None:continue
        results.append({'protocol':protocol,'cause_group':group,'cause_value':value,'cause_label':label,'time_to_wait_seconds':fail[8],
                        'request_at':req[4],'failure_at':fail[4],'request_frame':req[5],'failure_frame':fail[5],
                        'f1_transaction_id_matched':protocol=='f1ap','reciprocal_sctp_init_tags_matched':True})
    # A complete capture may contain retries on distinct associations; each is separately correlated.
    return {'status':'WIRE_CORRELATED_SETUP_REJECTION' if results else 'NO_QUALIFIED_REJECTION_NOT_HEALTH_PROOF','qualified_rejections':results}
