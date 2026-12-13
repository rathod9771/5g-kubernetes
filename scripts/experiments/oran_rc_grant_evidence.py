#!/usr/bin/env python3
"""Fail closed on missing demand or allocation violations in three RC phases."""
import json
import re
import unittest
from pathlib import Path
STATE=re.compile(r"ORAN_RC_SCHED_STATE ue=(\d+) dl_min=(\d+) dl_max=(\d+) ul_min=(\d+) ul_max=(\d+)")
GRANT=re.compile(r"ORAN_RC_NEW_GRANT ue=(\d+) dir=(DL|UL) cap=(\d+) prbs=(\d+)")
CAPS=(51,12,51)
def qualify(log,ue):
    phases=[{"cap":cap,"DL":[],"UL":[]} for cap in CAPS]
    phase=-1
    for line in log.splitlines():
        m=STATE.search(line)
        if m:
            who,dlmin,dlmax,ulmin,ulmax=map(int,m.groups())
            if who!=ue: continue
            if phase<0 and (dlmin,dlmax,ulmin,ulmax)!=(0,51,0,51): continue
            if phase>=0 and (dlmin,dlmax,ulmin,ulmax)==(0,CAPS[phase],0,CAPS[phase]): continue
            phase+=1
            if phase>=len(CAPS) or (dlmin,dlmax,ulmin,ulmax)!=(0,CAPS[phase],0,CAPS[phase]):
                raise RuntimeError("Unexpected same-UE scheduler transition "+line)
            continue
        m=GRANT.search(line)
        if not m or phase<0: continue
        who,dir,cap,prbs=m.groups()
        if int(who)!=ue: continue
        cap,prbs=int(cap),int(prbs)
        if cap!=CAPS[phase] or not 1<=prbs<=cap:
            raise RuntimeError("Grant exceeds active policy or invalid phase "+line)
        phases[phase][dir].append(prbs)
    if phase!=2: raise RuntimeError("Missing restrict/restore sequence")
    result=[]
    for i,p in enumerate(phases):
        row={"phase":("baseline","restricted","restored")[i],"cap":p["cap"]}
        for d in ("DL","UL"):
            a=p[d]
            if len(a)<10: raise RuntimeError(f"Insufficient {d} new-transmission grants in {row['phase']}: {len(a)}")
            row[d]={"count":len(a),"max":max(a),"min":min(a),"above_12":sum(v>12 for v in a)}
            if i!=1 and row[d]["above_12"]<1:
                raise RuntimeError(f"No above-cap demand demonstrated in {row['phase']} {d}")
        result.append(row)
    return result

def traffic_summary(data):
    if data.get("error"): raise RuntimeError("iperf3 error: "+str(data["error"]))
    if data.get("start",{}).get("test_start",{}).get("bidirectional") not in (1,True):
        # Some releases omit this flag; require both direction result objects instead.
        pass
    end=data.get("end",{})
    result={}
    for name in ("sum_received","sum_received_bidir_reverse"):
        s=end.get(name)
        if not isinstance(s,dict) or s.get("bytes",0)<=0 or s.get("seconds",0)<30:
            raise RuntimeError("Missing sustained traffic direction "+name)
        result[name]={"bytes":s["bytes"],"seconds":s["seconds"],"bits_per_second":s.get("bits_per_second")}
    return result

class Tests(unittest.TestCase):
    def fixture(self):
        lines=[]
        for cap in CAPS:
            lines.append(f"ORAN_RC_SCHED_STATE ue=0 dl_min=0 dl_max={cap} ul_min=0 ul_max={cap}")
            for d in ("DL","UL"):
                lines.extend(f"ORAN_RC_NEW_GRANT ue=0 dir={d} cap={cap} prbs={cap}" for _ in range(10))
        return lines
    def test_good(self): self.assertEqual(len(qualify("\n".join(self.fixture()),0)),3)
    def test_violation(self):
        with self.assertRaises(RuntimeError): qualify("\n".join(self.fixture()).replace("cap=12 prbs=12","cap=12 prbs=13",1),0)
    def test_no_demand(self):
        with self.assertRaises(RuntimeError): qualify("\n".join(self.fixture()).replace("cap=51 prbs=51","cap=51 prbs=12"),0)
    def test_missing_phase(self):
        with self.assertRaises(RuntimeError): qualify("\n".join(self.fixture()[:42]),0)
    def test_wrong_ue(self):
        with self.assertRaises(RuntimeError): qualify("\n".join(self.fixture()),1)
    def test_insufficient(self):
        a=self.fixture();del a[1]
        with self.assertRaises(RuntimeError): qualify("\n".join(a),0)
    def test_traffic(self):
        s={"bytes":1000,"seconds":40,"bits_per_second":200}
        self.assertEqual(len(traffic_summary({"end":{"sum_received":s,"sum_received_bidir_reverse":s}})),2)
    def test_traffic_missing(self):
        with self.assertRaises(RuntimeError): traffic_summary({"end":{}})
if __name__=="__main__":
    unittest.main()
