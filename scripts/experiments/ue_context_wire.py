"""Positive UE context establishment evidence; no payload or permanent identities."""
import ipaddress
import json
import re

def verify_pairs(read, scope, proto, initial, request, response, failure, id_field, expected, initial_scope, request_scope, response_scope):
    """read(filter, id field) returns (frame, temporary context identifier)."""
    def rows(message, direction):
        return read(f"({scope}) && ({direction}) && {proto}.{message}_element", id_field)
    initial_rows=rows(initial,initial_scope)
    req=rows(request,request_scope)
    rsp=rows(response,response_scope)
    failed=rows(failure,response_scope)
    if failed:
        raise RuntimeError(proto+" context setup failure observed")
    ids={uid for _,uid in req}
    if len(ids)!=expected or {uid for _,uid in rsp}!=ids:
        raise RuntimeError(proto+" unexpected context cardinality")
    proof=[]
    for uid in sorted(ids):
        a=min(frame for frame,key in req if key==uid)
        b=min(frame for frame,key in rsp if key==uid)
        if a>=b:
            raise RuntimeError(proto+" context message ordering failure")
        if proto=="ngap":
            start=[frame for frame,key in initial_rows if key==uid and frame<a]
            if not start:
                raise RuntimeError(proto+" missing correlated initial message")
            first=min(start)
        else:
            # Initial UL RRC has a DU UE ID, not necessarily a CU UE ID.
            # Correlate setup by CU UE ID, and initial RRC by isolated DU peer.
            start=[frame for frame,_ in initial_rows if frame<a]
            if not start:
                raise RuntimeError(proto+" missing preceding initial RRC transfer")
            first=min(start)
        proof.append({"context_id":uid,"initial_frame":first,"request_frame":a,"response_frame":b})
    return proof

def qualify(sh, pcap, cu, core, amf_service, cu_service, dus):
    if len(dus) not in (1,2) or len(set(dus.values()))!=len(dus):
        raise RuntimeError("Unexpected DU topology")
    for addr in (cu,core,amf_service,cu_service,*dus.values()):
        ipaddress.IPv4Address(addr)
    catalog=sh("tshark","-G","fields",timeout=40)
    names={row.split("\t")[2] for row in catalog.splitlines() if row.startswith("F\t") and len(row.split("\t"))>2}
    def read(expr,field):
        # For F1 initial RRC use the DU UE ID; it need not contain CU UE ID.
        if "f1ap.InitialULRRCMessageTransfer_element" in expr:
            field="f1ap.GNB_DU_UE_F1AP_ID"
        if field not in names:
            raise RuntimeError("Required decoder field unavailable: "+field)
        raw=sh("tshark","-n","-r",str(pcap),"-Y",expr,"-T","fields","-E","occurrence=f","-e","frame.number","-e",field,timeout=30)
        result=[]
        for line in raw.splitlines():
            p=line.split("\t")
            if len(p)!=2 or not all(re.fullmatch(r"[0-9]{1,16}",x) for x in p):
                raise RuntimeError("Missing or invalid temporary context ID")
            result.append(tuple(map(int,p)))
        return result
    n2=f"ip.addr=={cu} && (ip.addr=={core} || ip.addr=={amf_service})"
    ul=f"ip.src=={cu}"
    dl=f"ip.src=={core} || ip.src=={amf_service}"
    ng=verify_pairs(read,n2,"ngap","InitialUEMessage","InitialContextSetupRequest","InitialContextSetupResponse","InitialContextSetupFailure","ngap.RAN_UE_NGAP_ID",len(dus),ul,dl,ul)
    f1={}
    for label,du in dus.items():
        scope=f"ip.addr=={du} && (ip.addr=={cu} || ip.addr=={cu_service})"
        up=f"ip.src=={du}"
        down=f"ip.src=={cu} || ip.src=={cu_service}"
        f1[label]=verify_pairs(read,scope,"f1ap","InitialULRRCMessageTransfer","UEContextSetupRequest","UEContextSetupResponse","UEContextSetupFailure","f1ap.GNB_CU_UE_F1AP_ID",1,up,down,up)
    print("F1_CU_CONTEXT_IDS",json.dumps({label:rows[0]["context_id"] for label,rows in f1.items()},sort_keys=True),flush=True)
    if len({p[0]["context_id"] for p in f1.values()})!=len(dus):
        raise RuntimeError("F1 CU UE context identity collision")
    proof={"status":"ORDERED_UE_CONTEXT_ESTABLISHMENT_PASS","ngap":ng,"f1ap":f1,"scope":"Positive setup only; correlation within each interface, not F1-to-NGAP identity mapping; no release/modification or RF certification"}
    print(json.dumps(proof),flush=True)
    return proof
