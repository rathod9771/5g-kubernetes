#!/usr/bin/env python3
"""Bounded paced UDP demand for a disposable one-UE lab, no TCP teardown dependency."""
import argparse
import ipaddress
import json
import select
import socket
import struct
import subprocess
import sys
import time

PORT=49000
SIZE=1200
MAGIC=b"ORANRC03"
HEADER=struct.Struct("!8sQ")

def run(local,peer,start,duration,mbps):
    a,b=ipaddress.ip_address(local),ipaddress.ip_address(peer)
    net=ipaddress.ip_network("10.45.0.0/16")
    loop=(local,peer) in (("127.0.0.1","127.0.0.2"),("127.0.0.2","127.0.0.1"))
    if not loop and (a not in net or b not in net or a==b or "10.45.0.1" not in (local,peer)):
        raise ValueError("Non-lab endpoint")
    if not 1<=duration<=60 or not 0.1<=mbps<=20:
        raise ValueError("Load exceeds bounded experiment")
    if not 0.5<=start-time.time()<=20:
        raise ValueError("Invalid scheduled start")
    sock=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,2*1024*1024)
    sock.setsockopt(socket.SOL_SOCKET,socket.SO_SNDBUF,512*1024)
    sock.bind((local,PORT))
    sock.setblocking(False)
    start_mono=time.monotonic()+start-time.time()
    deadline=start_mono+duration
    interval=SIZE*8/(mbps*1e6)
    sent=0; errors=0; seq=0; seen=set()
    bins=[{"sent":0,"received":0} for _ in range(duration)]
    print(json.dumps({"event":"ready","local":local,"peer":peer,"start":start,"duration":duration,"mbps":mbps}),flush=True)
    next_send=start_mono
    body=bytes(SIZE-HEADER.size)
    try:
        while True:
            now=time.monotonic()
            if now>=deadline: break
            if now<start_mono:
                time.sleep(min(0.02,start_mono-now)); continue
            index=min(duration-1,int(now-start_mono))
            # Cap catch-up bursts to avoid unlimited queued traffic on a loaded runner.
            if next_send<now-0.010: next_send=now-0.010
            for _ in range(16):
                if next_send>time.monotonic() or time.monotonic()>=deadline: break
                seq+=1
                try:
                    count=sock.sendto(HEADER.pack(MAGIC,seq)+body,(peer,PORT))
                    if count!=SIZE: raise RuntimeError("Short UDP send")
                    sent+=1; bins[index]["sent"]+=1
                except BlockingIOError:
                    errors+=1
                next_send+=interval
            for _ in range(128):
                try: payload,addr=sock.recvfrom(SIZE+1)
                except BlockingIOError: break
                if addr!=(peer,PORT) or len(payload)!=SIZE: continue
                magic,n=HEADER.unpack_from(payload)
                if magic!=MAGIC or n==0 or n in seen: continue
                seen.add(n); bins[index]["received"]+=1
            if next_send>time.monotonic():
                select.select([sock],[],[],min(0.002,max(0,next_send-time.monotonic())))
    finally: sock.close()
    print(json.dumps({"event":"result","local":local,"peer":peer,"start":start,"duration":duration,
        "mbps":mbps,"payload_bytes":SIZE,"sent":sent,"received":len(seen),"send_would_block":errors,
        "bins":bins,"elapsed":time.monotonic()-start_mono}),flush=True)

def self_test():
    start=time.time()+2.0
    args=[sys.executable,__file__]
    a=subprocess.Popen(args+["127.0.0.1","127.0.0.2",str(start),"2","0.5"],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    b=subprocess.Popen(args+["127.0.0.2","127.0.0.1",str(start),"2","0.5"],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    for p in (a,b):
        out,err=p.communicate(timeout=10)
        if p.returncode: raise RuntimeError(err)
        r=json.loads(out.splitlines()[-1])
        if r["event"]!="result" or r["sent"]<50 or r["received"]<50:
            raise RuntimeError("Loopback traffic self-test failed "+out)
    print("RC_UDP_ENDPOINT_LOOPBACK_PASS")

if __name__=="__main__":
    if sys.argv[1:]==["--self-test"]:
        self_test()
    else:
        ap=argparse.ArgumentParser()
        ap.add_argument("local");ap.add_argument("peer");ap.add_argument("start",type=float)
        ap.add_argument("duration",type=int);ap.add_argument("mbps",type=float)
        a=ap.parse_args()
        run(a.local,a.peer,a.start,a.duration,a.mbps)
