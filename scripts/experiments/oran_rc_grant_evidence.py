#!/usr/bin/env python3
"""Fail closed on missing demand or allocation violations in three RC phases."""
import json
import re
import unittest
from pathlib import Path
STATE=re.compile(r"ORAN_RC_SCHED_STATE ue=(\d+) dl_min=(\d+) dl_max=(\d+) ul_min=(\d+) ul_max=(\d+)")
GRANT=re.compile(r"ORAN_RC_NEW_GRANT ue=(\d+) dir=(DL|UL) cap=(\d+) prbs=(\d+)")
CAPS=(51,12,51)
LOAD_MBPS={"core":2.5,"ue":4.5}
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

def traffic_summary(data,control_start,control_end):
    if set(data)!={"core","ue"}: raise RuntimeError("Missing UDP endpoint proof")
    core,ue=data["core"],data["ue"]
    if core.get("local")!="10.45.0.1" or core.get("peer")!=ue.get("local") or ue.get("peer")!=core.get("local"):
        raise RuntimeError("Traffic endpoint identity mismatch")
    if any(x.get("event")!="result" or x.get("duration")!=55 or x.get("mbps")!=LOAD_MBPS[role] or x.get("payload_bytes")!=1200
           or not 54.5<=x.get("elapsed",0)<=57 for role,x in data.items()):
        raise RuntimeError("Incomplete timed UDP run")
    if core.get("start")!=ue.get("start"): raise RuntimeError("Unsynchronized UDP endpoints")
    origin=core["start"]
    if not origin<=control_start<control_end<=origin+55:
        raise RuntimeError("Control not fully within bidirectional load window")
    for role,x in data.items():
        bins=x.get("bins",[])
        if len(bins)!=55 or any(set(v)!={"sent","received"} or any(type(n)!=int or n<0 for n in v.values()) for v in bins):
            raise RuntimeError("Invalid UDP interval counters")
        for key in ("sent","received"):
            if sum(v[key] for v in bins)!=x.get(key) or x[key]<=0:
                raise RuntimeError("Inconsistent UDP total "+key)
        if x["sent"]<max(10000,int(55*LOAD_MBPS[role]*1e6/(1200*8)*0.8)):
            raise RuntimeError("Insufficient offered UDP load "+role)
    if core["received"]>ue["sent"] or ue["received"]>core["sent"]:
        raise RuntimeError("Impossible UDP receive count")
    both=[i for i,(c,u) in enumerate(zip(core["bins"],ue["bins"])) if min(c["sent"],c["received"],u["sent"],u["received"])>0]
    if len(both)<30: raise RuntimeError("Insufficient overlapping bidirectional traffic seconds")
    lo=int(control_start-origin); hi=min(55,int(control_end-origin)+1)
    for i in range(lo,hi,5):
        if not any(j in both for j in range(i,min(i+5,hi))):
            raise RuntimeError("No bidirectional traffic during control interval "+str(i))
    return {"transport":"paced UDP","duration":55,"target_mbps":{"DL":LOAD_MBPS["core"],"UL":LOAD_MBPS["ue"]},
            "common_active_seconds":len(both),"control_interval_seconds":[control_start-origin,control_end-origin],
            "UL":{"sent":ue["sent"],"received":core["received"],"received_bytes":core["received"]*1200,"delivery_ratio":core["received"]/ue["sent"]},
            "DL":{"sent":core["sent"],"received":ue["received"],"received_bytes":ue["received"]*1200,"delivery_ratio":ue["received"]/core["sent"]}}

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
    def load_fixture(self):
        def ep(local,peer,role,n):
            return {"event":"result","local":local,"peer":peer,"duration":55,"mbps":LOAD_MBPS[role],"start":100,
                    "elapsed":55,"payload_bytes":1200,"sent":55*n,"received":5500,
                    "bins":[{"sent":n,"received":100} for _ in range(55)]}
        return {"core":ep("10.45.0.1","10.45.0.2","core",250),"ue":ep("10.45.0.2","10.45.0.1","ue",450)}
    def test_traffic(self):
        self.assertEqual(traffic_summary(self.load_fixture(),103,140)["common_active_seconds"],55)
    def test_traffic_missing(self):
        with self.assertRaises(RuntimeError): traffic_summary({},103,140)
    def test_control_outside_window(self):
        with self.assertRaises(RuntimeError): traffic_summary(self.load_fixture(),103,156)
    def test_direction_gap(self):
        d=self.load_fixture()
        for v in d["core"]["bins"][5:20]: v["received"]=0
        d["core"]["received"]=4000
        with self.assertRaises(RuntimeError): traffic_summary(d,105,140)
    def test_wrong_rate(self):
        d=self.load_fixture(); d["core"]["mbps"]=16
        with self.assertRaises(RuntimeError): traffic_summary(d,103,140)
    def test_low_offered_load(self):
        d=self.load_fixture()
        for v in d["ue"]["bins"]: v["sent"]=200
        d["ue"]["sent"]=11000
        with self.assertRaises(RuntimeError): traffic_summary(d,103,140)
    def test_impossible_count(self):
        d=self.load_fixture()
        for v in d["core"]["bins"]: v["received"]=600
        d["core"]["received"]=33000
        with self.assertRaises(RuntimeError): traffic_summary(d,103,140)
if __name__=="__main__":
    unittest.main()
