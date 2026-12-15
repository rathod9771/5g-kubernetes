#!/usr/bin/env python3
"""Multi-flow policy, mapping and isolated UDP echo proof."""
import copy
import json
import re
import select
import subprocess
import unittest
from collections import Counter
from oran_oai_multidrb_evidence import policy as original_policy, ASSIGN, QFI

PORTS={"2":24002,"3":24003,"9":24009}

def policy(doc):
    doc=original_policy(doc)
    rules=doc["slice"][0]["session"][0]["pcc_rule"]
    for cls in ("2","3"):
        rule=copy.deepcopy(rules[0])
        rule["qos"]["index"]=int(cls)
        rule["flow"]=[{"direction":3,"description":f"permit out udp from 10.45.0.1/32 {PORTS[cls]} to assigned 1-65535"}]
        rules.append(rule)
    return doc

def assignments(log):
    rows=sorted(set(tuple(map(int,m)) for m in ASSIGN.findall(log)))
    if len(rows)!=4 or len({(r[0],r[4]) for r in rows})!=1 or {r[3] for r in rows}!={1,2,3,9}:
        raise RuntimeError("Expected four unique QFIs in one UE/session: "+str(rows))
    if len({r[2] for r in rows})!=4 or any(not 1<=r[1]<=32 or not 1<=r[2]<=63 for r in rows):
        raise RuntimeError("Invalid QFI/DRB identity")
    m={"ue":rows[0][0],"session":rows[0][4],"flows":{str(r[3]):{"drb":r[1],"qfi":r[2]} for r in rows}}
    candidate(m)
    return m

def candidate(m):
    flows=m["flows"]
    gbr=[flows[c] for c in ("1","2","3")]
    counts=Counter(x["drb"] for x in gbr)
    if sorted(counts.values())!=[1,2] or flows["9"]["drb"] in counts:
        raise RuntimeError("No compatible non-default 2+1 GBR layout")
    source=next(d for d,n in counts.items() if n==2)
    target=next(d for d,n in counts.items() if n==1)
    return next(x for x in gbr if x["drb"]==source),target

def echo_traffic(k,ue_ip,labels):
    base=["kubectl","--context",k.CTX,"-n",k.NS,"exec"]
    result={}
    for cls,port in PORTS.items():
        k.demand(labels)
        exe="/opt/qualification-echo/echo"
        server=subprocess.Popen(base+["deployment/qualification-core","--",exe,"server","10.45.0.1",str(port)],
                                stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
        try:
            if not select.select([server.stdout],[],[],20)[0] or server.stdout.readline().strip()!="READY":
                raise RuntimeError("UDP echo server not ready")
            client=subprocess.run(base+["deployment/qualification-ue","--",exe,"client",ue_ip,"10.45.0.1",str(port)],
                                  capture_output=True,text=True,timeout=25,check=True)
            log,_=server.communicate(timeout=15)
            if server.returncode or "SERVER_PASS 4" not in log or "CLIENT_PASS 4" not in client.stdout:
                raise RuntimeError("UDP echo proof incomplete")
            result[cls]={"port":port,"roundtrips":4}
        finally:
            if server.poll() is None:
                server.kill()
                server.wait(timeout=5)
    return result

def udp_wire(frames,cu,core,mapping,echo_proof):
    proof={}
    for cls,port in PORTS.items():
        if echo_proof[cls]!={"port":port,"roundtrips":4}: raise RuntimeError("UDP application gate")
        qfi=mapping["flows"][cls]["qfi"]
        proof[cls]={"port":port,"qfi":qfi,"roundtrips":4}
        for d,src,dst in (("UL",cu,core),("DL",core,cu)):
            base=f"gtp.message==255 && udp.dstport==2152 && ip.src=={src} && ip.dst=={dst} && udp.port=={port}"
            all_frames=frames(base)
            good=frames(base+f" && {QFI}=={qfi}")
            proof[cls][d]={"all":len(all_frames),"expected":len(good)}
            if len(good)<4 or all_frames!=good: raise RuntimeError("UDP QFI mismatch "+cls+" "+d)
    print("OAI_MULTIFLOW_UDP_PROOF="+json.dumps(proof),flush=True)
    return proof

class Tests(unittest.TestCase):
    def log(self):
        return "\n".join(f"UE 1: assigned DRB {d} to QFI {q} (5QI {c}) in PDU session 1" for d,q,c in ((1,1,9),(2,2,1),(2,3,2),(3,4,3)))
    def test_mapping(self): self.assertEqual(candidate(assignments(self.log())),({"drb":2,"qfi":2},3))
    def test_empty_source(self):
        with self.assertRaises(RuntimeError): assignments(self.log().replace("DRB 2 to QFI 3","DRB 4 to QFI 3"))
    def test_default(self):
        with self.assertRaises(RuntimeError): assignments(self.log().replace("DRB 3 to QFI 4","DRB 1 to QFI 4"))
    def test_policy(self):
        p=policy({"slice":[{"session":[{"name":"internet","qos":{"index":9},"pcc_rule":[]}]}]})
        self.assertEqual([r["qos"]["index"] for r in p["slice"][0]["session"][0]["pcc_rule"]],[1,2,3])
    def test_wrong_qfi(self):
        with self.assertRaises(RuntimeError):
            udp_wire(lambda x:[1,2,3,4] if QFI not in x else [1], "a","b",assignments(self.log()),{c:{"port":p,"roundtrips":4} for c,p in PORTS.items()})
if __name__=="__main__": unittest.main()
