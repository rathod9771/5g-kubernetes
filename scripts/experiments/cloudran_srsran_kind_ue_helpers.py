#!/usr/bin/env python3
"""Scoped helper for Cloud-RAN srsRAN hosted kind UE qualification."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import time
import yaml

ROOT=Path(__file__).resolve().parents[2]
CTX="kind-cloudran-srs-ue"
NS="oran-oai-live"
CORE="localhost/cloudran-srs-ue/open5gs:2.7.2-f8a3aa0115c5"
CU="oaisoftwarealliance/oai-gnb:2026.w13"
DU="oaisoftwarealliance/oai-gnb:2026.w25"

def sh(*args,timeout=180,check=True):
    p=subprocess.run(args,text=True,capture_output=True,timeout=timeout)
    if p.returncode and check:
        raise RuntimeError(f"{args[0]} {args[1:4]}: {p.stderr[-3000:]}")
    return p.stdout
def kub(*args,**kwargs):
    return sh("kubectl","--context",CTX,"-n",NS,*args,**kwargs)
def apply(obj):
    subprocess.run(["kubectl","--context",CTX,"-n",NS,"apply","-f","-"],
                   input=yaml.safe_dump(obj),text=True,check=True,timeout=60)
def helm(*args):
    return sh("helm","--kube-context",CTX,"-n",NS,*args)
def pod_for(label):
    data=json.loads(kub("get","pods","-l","app="+label,"-o","json"))
    if len(data["items"])!=1: raise RuntimeError("Unexpected pod count: "+label)
    return data["items"][0]
def demand(labels):
    for label in labels:
        pod=pod_for(label)
        if pod["status"].get("phase")!="Running":
            raise RuntimeError(label+" pod not running")
        for status in pod["status"].get("containerStatuses",[]):
            if status["restartCount"] or "running" not in status["state"]:
                raise RuntimeError(label+" container not continuously running")
def wait_pod(label):
    kub("wait","--for=condition=Ready","pod","-l","app="+label,"--timeout=120s",timeout=135)
def service(name,app,port,proto):
    apply({"apiVersion":"v1","kind":"Service","metadata":{"name":name},
           "spec":{"selector":{"app":app},"ports":[{"name":"transport","port":port,"targetPort":port,"protocol":proto}]}})
    return json.loads(kub("get","svc",name,"-o","json"))["spec"]["clusterIP"]
