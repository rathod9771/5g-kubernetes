#!/usr/bin/env python3
"""Scoped CI API continuity checks; no changes to canonical harness or cluster."""
import json
import os
from pathlib import Path
import re
import subprocess
import time
import unittest
from unittest.mock import patch

TRANSIENT=re.compile(r"TLS handshake timeout|i/o timeout|context deadline exceeded|connection refused|connection reset by peer|unexpected EOF|server is currently unable to handle the request|Too Many Requests",re.I)
_path=None
_k=None
def record(d):
    if _path:
        with _path.open("a") as f: f.write(json.dumps({"time":time.time(),**d})+"\n")
def health(phase):
    # No pod specs, credentials or packet payloads in diagnostic artifact.
    d={"phase":phase,"loadavg":Path("/proc/loadavg").read_text().strip()}
    for name in ("cpu","memory","io"):
        p=Path("/proc/pressure")/name
        if p.exists(): d[name+"_psi"]=p.read_text().strip()
    d["memory"]={k:v for k,v in (line.split(":",1) for line in Path("/proc/meminfo").read_text().splitlines()) if k in ("MemAvailable","MemTotal","SwapFree")}
    for name,cmd in (("api_ready",["kubectl","--context","kind-oran-ci","--request-timeout=8s","get","--raw=/readyz"]),
                     ("node_stats",["docker","stats","--no-stream","--format","{{.CPUPerc}} {{.MemUsage}} {{.PIDs}}","oran-ci-control-plane"])):
        try:
            r=subprocess.run(cmd,capture_output=True,text=True,timeout=12)
            d[name]={"rc":r.returncode,"output":r.stdout.strip()[:512],"error":r.stderr.strip()[:512]}
        except (OSError,subprocess.TimeoutExpired) as e: d[name]={"error":type(e).__name__}
    record(d)
    print("OAI_CI_API_HEALTH="+json.dumps(d),flush=True)

def read_kub(*args,timeout=180,check=True):
    # Only retry idempotent API reads. No replay of exec, apply, delete or
    # protocol operations; preserve the original implementation for those.
    if not args or args[0] not in ("get","logs"):
        return _original(*args,timeout=timeout,check=check)
    command=["kubectl","--context",_k.CTX,"-n",_k.NS,"--request-timeout=20s",*args]
    start=time.monotonic()
    last=""
    for i in range(3):
        try:
            p=subprocess.run(command,text=True,capture_output=True,timeout=min(timeout,30))
            if p.returncode==0: return p.stdout
            last=p.stderr[-1500:]
            retry=bool(TRANSIENT.search(last))
        except subprocess.TimeoutExpired:
            last="subprocess read timeout"
            retry=True
        if not retry: break
        record({"phase":"transient_read_failure","verb":args[0],"attempt":i+1,"error":last,"elapsed":round(time.monotonic()-start,3)})
        print(f"OAI_CI_API_READ_RETRY verb={args[0]} attempt={i+1} error={last}",flush=True)
        if i<2: time.sleep(2*(i+1))
    if check: raise RuntimeError("Kubernetes read failed: "+last)
    return ""

def validate_pods(items,labels):
    for label in labels:
        matches=[p for p in items if p.get("metadata",{}).get("labels",{}).get("app")==label]
        if len(matches)!=1: raise RuntimeError("Unexpected pod count: "+label)
        pod=matches[0];s=pod.get("status",{})
        if s.get("phase")!="Running" or pod["metadata"].get("deletionTimestamp"):
            raise RuntimeError(label+" pod not continuously running")
        containers=s.get("containerStatuses",[])
        expected={c["name"] for c in pod["spec"]["containers"]}
        if {c["name"] for c in containers}!=expected:
            raise RuntimeError(label+" incomplete status")
        for c in containers:
            if c["restartCount"] or "running" not in c["state"] or not c["ready"]:
                raise RuntimeError(label+" unhealthy or restarted")
        for c in s.get("initContainerStatuses",[]):
            if c["restartCount"] or c["state"].get("terminated",{}).get("exitCode")!=0:
                raise RuntimeError(label+" init failed or restarted")

def demand(labels):
    # One LIST instead of six sequential LIST calls per poll.
    if not labels: return
    data=json.loads(read_kub("get","pods","-l","app in ("+",".join(labels)+")","-o","json"))
    validate_pods(data["items"],labels)

def install(k,path):
    global _k,_path,_original
    if os.getenv("GITHUB_ACTIONS")!="true" or os.getenv("RUNNER_ENVIRONMENT")!="github-hosted" or k.CTX!="kind-oran-ci":
        raise RuntimeError("isolated CI only")
    _k=k;_path=path;_original=k.kub
    k.kub=read_kub;k.demand=demand
    health("before_deploy")

class Tests(unittest.TestCase):
    def pod(self,name):
        return {"metadata":{"labels":{"app":name}},"spec":{"containers":[{"name":"main"}]},
                "status":{"phase":"Running","containerStatuses":[{"name":"main","restartCount":0,"ready":True,"state":{"running":{}}}]}}
    def test_batch(self): validate_pods([self.pod("a"),self.pod("b")],["a","b"])
    def test_duplicate(self):
        with self.assertRaises(RuntimeError): validate_pods([self.pod("a"),self.pod("a")],["a"])
    def test_restart(self):
        a=self.pod("a");a["status"]["containerStatuses"][0]["restartCount"]=1
        with self.assertRaises(RuntimeError): validate_pods([a],["a"])
    def test_missing(self):
        with self.assertRaises(RuntimeError): validate_pods([self.pod("a")],["b"])
    def test_unready(self):
        a=self.pod("a");a["status"]["containerStatuses"][0]["ready"]=False
        with self.assertRaises(RuntimeError): validate_pods([a],["a"])
    def test_transient_filter(self):
        self.assertTrue(TRANSIENT.search("net/http: TLS handshake timeout"))
        self.assertFalse(TRANSIENT.search("Error from server (Forbidden)"))
if __name__=="__main__": unittest.main()
