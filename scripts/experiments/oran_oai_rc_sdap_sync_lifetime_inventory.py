#!/usr/bin/env python3
"""Inventory pinned SDAP pointer access/lifetime boundaries; not a proof of safety."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
root,out=map(Path,sys.argv[1:])
pin="31eb466a7d598a7f0a8850b0a7405dca16290b9a"
def git(*args):
    return subprocess.run(["git","-C",str(root),*args],text=True,capture_output=True,check=True).stdout
if git("rev-parse","HEAD").strip()!=pin or git("status","--porcelain").strip():
    raise RuntimeError("unexpected source pin or dirty checkout")
patterns={
    "raw_entity_lookup":r"nr_sdap_get_entity[[:space:]]*\(",
    "entity_pointer_fields":r"(qfi2drb_table|sdap_entity_llist|next_entity|qfi2drb_map_update|qfi2drb_map_add|qfi2drb_map_delete)",
    "lifecycle_entrypoints":r"(nr_sdap_addmod_entity|nr_sdap_delete_entity|nr_sdap_delete_ue_entities|nr_sdap_release_drb|nr_sdap_tun_attach|nr_sdap_tun_detach|nr_sdap_tun_destroy)[[:space:]]*\(",
    "packet_entrypoints":r"(sdap_data_req|sdap_data_ind)[[:space:]]*\(",
    "mapping_override":r"nr_sdap_entity_update_qos_flows[[:space:]]*\(",
}
records={}
for key,pattern in patterns.items():
    lines=git("grep","-n","-E",pattern,"--","*.c","*.h","*.cpp","*.hpp").splitlines()
    if key=="entity_pointer_fields":
        lines=[l for l in lines if "SDAP" in l or "sdap" in l.lower() or "qfi2drb" in l]
    if not lines:
        raise RuntimeError("empty source inventory: "+key)
    records[key]=lines
paths=sorted({l.split(":",1)[0] for ls in records.values() for l in ls})
out.parent.mkdir(parents=True,exist_ok=True)
data={"status":"OAI_RC_SDAP_LIFETIME_INVENTORY_COMPLETE","pin":pin,"counts":{k:len(v) for k,v in records.items()},"paths":paths,"source_sha256":{p:hashlib.sha256((root/p).read_bytes()).hexdigest() for p in paths},"callsite_inventory":records,"entity_lifetime_qualified":False,"live_rc":False,"production_decision":"NO_GO"}
out.write_text(json.dumps(data,indent=2)+"\n")
print(json.dumps({"status":data["status"],"counts":data["counts"],"paths":paths,"entity_lifetime_qualified":False}),flush=True)
