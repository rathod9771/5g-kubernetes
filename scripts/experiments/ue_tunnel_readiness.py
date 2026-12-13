"""Read-only TUN and route readiness for disposable synthetic UE pods."""
import ipaddress
import json
import re
import time

def observe_tunnel(kub,release):
    state={"ready":False,"ipv4":None,"route_dev":None,"reason":"TUN_NOT_READY"}
    def read(*args):
        return kub("exec","deployment/"+release,"-c","ue","--",*args,timeout=8)
    try:
        rows=json.loads(read("ip","-j","-4","addr","show","dev","oaitun_ue1"))
        if len(rows)!=1 or rows[0].get("ifname")!="oaitun_ue1" or "UP" not in rows[0].get("flags",[]):
            return state
        addresses=[a["local"] for a in rows[0].get("addr_info",[]) if a.get("family")=="inet"]
        if len(addresses)!=1 or ipaddress.IPv4Address(addresses[0]) not in ipaddress.IPv4Network("10.45.0.0/16"):
            return state
        state["ipv4"]=addresses[0]
        state["reason"]="ROUTE_NOT_READY"
        route=json.loads(read("ip","-j","route","get","10.45.0.1","from",addresses[0],"oif","oaitun_ue1"))
        if len(route)!=1:
            return state
        state["route_dev"]=route[0].get("dev") if route[0].get("dev")=="oaitun_ue1" else None
        if state["route_dev"]!="oaitun_ue1" or route[0].get("type","unicast")!="unicast":
            return state
        state.update(ready=True,reason="READY")
        return state
    except (RuntimeError,ValueError,KeyError,TypeError,OSError):
        return state

def wait_tunnel(kub,release,timeout=25,clock=time.monotonic,pause=time.sleep):
    deadline=clock()+timeout
    previous=None
    while clock()<deadline:
        state=observe_tunnel(kub,release)
        if state["ready"] and state["ipv4"]==previous:
            return state
        previous=state["ipv4"] if state["ready"] else None
        pause(1)
    raise RuntimeError("UE tunnel/route readiness timeout "+release)
