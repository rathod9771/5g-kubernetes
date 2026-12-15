#!/usr/bin/env python3
"""Scoped gNB SDAP mapping synchronization. Entity lifetime is NOT qualified."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

PIN="31eb466a7d598a7f0a8850b0a7405dca16290b9a"
root,fixture,out=map(Path,sys.argv[1:])
out.mkdir(parents=True,exist_ok=True)
here=Path(__file__).resolve().parent
if subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()!=PIN:
    raise RuntimeError("wrong pinned source")
p=root/"openair2/SDAP/nr_sdap/nr_sdap_entity.c"
h=p.with_suffix(".h")
original=p.read_text()
s=original
header=h.read_text()
def one(s,a,b):
    if s.count(a)!=1:
        raise RuntimeError("source drift: "+a[:100])
    return s.replace(a,b,1)
def body(src,name):
    pattern=r"(?m)^(?:static )?(?:void|int|bool|nr_sdap_entity_t \*)\s*"+re.escape(name)+r"\([^;]*?\)\s*\n\{[\s\S]*?^\}"
    matches=re.findall(pattern,src)
    if len(matches)!=1:
        raise RuntimeError("function extraction drift: "+name)
    return matches[0]
lock=r'''
/* Experimental gNB map lock. No PDCP/GTP-U call may execute while held.
 * A caller must separately guarantee entity lifetime. UE paths unchanged. */
static pthread_mutex_t oran_rc_gnb_map_mutex = PTHREAD_MUTEX_INITIALIZER;
static void oran_rc_gnb_map_lock(void)
{
  int rc=pthread_mutex_lock(&oran_rc_gnb_map_mutex);
  AssertFatal(rc==0,"gNB SDAP mapping lock failed: %d\n",rc);
}
static void oran_rc_gnb_map_unlock(void)
{
  int rc=pthread_mutex_unlock(&oran_rc_gnb_map_mutex);
  AssertFatal(rc==0,"gNB SDAP mapping unlock failed: %d\n",rc);
}
static bool oran_rc_gnb_packet_view(const nr_sdap_entity_t *e, uint8_t qfi, qfi2drb_t *raw, int *resolved)
{
  if (!e || !e->is_gnb || qfi>=SDAP_MAX_QFI || !raw || !resolved)
    return false;
  oran_rc_gnb_map_lock();
  *raw=e->qfi2drb_table[qfi];
  *resolved=raw->drb_id?raw->drb_id:e->default_drb;
  oran_rc_gnb_map_unlock();
  return true;
}
bool nr_sdap_rc_copy_gnb_map(const nr_sdap_entity_t *e, qfi2drb_t out[SDAP_MAX_QFI], int *default_drb)
{
  if (!e || !e->is_gnb || !out || !default_drb)
    return false;
  oran_rc_gnb_map_lock();
  memcpy(out,e->qfi2drb_table,sizeof(e->qfi2drb_table));
  *default_drb=e->default_drb;
  oran_rc_gnb_map_unlock();
  return true;
}
'''
s=one(s,"#include <stdlib.h>","#include <stdlib.h>\n#include <pthread.h>")
s=one(s,"static nr_sdap_entity_info sdap_info;","static nr_sdap_entity_info sdap_info;\n"+lock)
# Keep existing UE lookup, but capture coherent gNB DRB and role in one lock.
txold=r'''  int drb_id = entity->qfi2drb_map(entity, qfi);

  if (drb_id != SDAP_MAP_RULE_EMPTY) {
    sdap_ul_tx = entity->qfi2drb_table[qfi].entity_role & SDAP_UL_TX; // UE TX entity
    sdap_dl_tx = entity->qfi2drb_table[qfi].entity_role & SDAP_DL_TX; // gNB TX entity
    LOG_D(SDAP, "TX - QFI: %u is mapped to DRB ID: %d\n", qfi, entity->qfi2drb_table[qfi].drb_id);
'''
txnew=r'''  int drb_id;
  qfi2drb_t packet_mapping;
  if (entity->is_gnb) {
    if (!oran_rc_gnb_packet_view(entity,qfi,&packet_mapping,&drb_id))
      return false;
  } else {
    drb_id=entity->qfi2drb_map(entity,qfi);
    packet_mapping=entity->qfi2drb_table[qfi];
  }

  if (drb_id != SDAP_MAP_RULE_EMPTY) {
    sdap_ul_tx = packet_mapping.entity_role & SDAP_UL_TX;
    sdap_dl_tx = packet_mapping.entity_role & SDAP_DL_TX;
    LOG_D(SDAP, "TX - QFI: %u is mapped to DRB ID: %d\n", qfi, packet_mapping.drb_id);
'''
s=one(s,txold,txnew)
s=one(s,r'LOG_D(SDAP, "TX - DRB ID: %d does not have SDAP header\n", entity->qfi2drb_table[qfi].drb_id);',
        r'LOG_D(SDAP, "TX - DRB ID: %d does not have SDAP header\n", packet_mapping.drb_id);')
s=one(s,"    const qfi2drb_t *mapping = &entity->qfi2drb_table[qfi];",
r'''    qfi2drb_t gnb_mapping;
    int resolved;
    if (entity->is_gnb && !oran_rc_gnb_packet_view(entity,qfi,&gnb_mapping,&resolved))
      return;
    const qfi2drb_t *mapping = entity->is_gnb ? &gnb_mapping : &entity->qfi2drb_table[qfi];''')
old=body(s,"nr_sdap_qfi2drb")
new=one(old,"  /* Fetch DRB ID mapped to QFI */",
r'''  if (entity->is_gnb) {
    qfi2drb_t raw;
    int resolved;
    return oran_rc_gnb_packet_view(entity,qfi,&raw,&resolved)?resolved:SDAP_MAP_RULE_EMPTY;
  }
  /* Fetch DRB ID mapped to QFI */''')
s=one(s,old,new)
# All published gNB map update operations are locked at their top-level entry;
# internal add/delete functions are invoked only under that lock or during
# unpublished initial construction. The UE end-marker path never takes it.
old=body(s,"nr_sdap_qfi2drb_map_update")
unlocked=one(old,"nr_sdap_qfi2drb_map_update(","oran_rc_sdap_map_update_unlocked(")
wrapper=r'''
static void nr_sdap_qfi2drb_map_update(nr_sdap_entity_t *entity, const sdap_config_t *sdap)
{
  if (entity->is_gnb) {
    oran_rc_gnb_map_lock();
    oran_rc_sdap_map_update_unlocked(entity,sdap);
    oran_rc_gnb_map_unlock();
  } else {
    oran_rc_sdap_map_update_unlocked(entity,sdap);
  }
}
'''
s=one(s,old,unlocked+"\n"+wrapper)
old=body(s,"nr_sdap_entity_update_qos_flows")
new=one(old,"  /* Derive SDAP role from entity configuration */",
        "  if (entity->is_gnb) oran_rc_gnb_map_lock();\n\n  /* Derive SDAP role from entity configuration */")
new=one(new,"  entity->qfi2drb_map_update(entity, &sdap);",
r'''  if (entity->is_gnb) {
    oran_rc_sdap_map_update_unlocked(entity,&sdap);
    oran_rc_gnb_map_unlock();
  } else {
    entity->qfi2drb_map_update(entity,&sdap);
  }''')
s=one(s,old,new)
old=body(s,"nr_sdap_release_drb")
new=one(old,"  if (sdap) {","  if (sdap) {\n    if (sdap->is_gnb) oran_rc_gnb_map_lock();")
new=one(new,"    }\n  }\n  else","    }\n    if (sdap->is_gnb) oran_rc_gnb_map_unlock();\n  }\n  else")
new=one(new,"        sdap->qfi2drb_table[i].drb_id = SDAP_NO_MAPPING_RULE;",
        "        {\n          if (sdap->is_gnb) sdap->qfi2drb_map_delete(sdap,i);\n          else sdap->qfi2drb_table[i].drb_id = SDAP_NO_MAPPING_RULE;\n        }")
s=one(s,old,new)
header=one(header,"void nr_sdap_entity_update_qos_flows(",
           "/* Caller must separately pin entity lifetime. No live RC authorization. */\nbool nr_sdap_rc_copy_gnb_map(const nr_sdap_entity_t *e, qfi2drb_t out[SDAP_MAX_QFI], int *default_drb);\n\nvoid nr_sdap_entity_update_qos_flows(")
# Reuse previous source-extracted fixture with the exact patched functions.
f=fixture.read_text()
f=one(f,"#include <assert.h>","#include <assert.h>\n#include <pthread.h>\n#include <stdatomic.h>\n#include <errno.h>")
f=one(f,"static void nr_sdap_qfi2drb_map_add(",lock+"\nstatic void nr_sdap_qfi2drb_map_add(")
for name in ("nr_sdap_qfi2drb","nr_sdap_entity_update_qos_flows"):
    f=one(f,body(original,name),body(s,name))
f=one(f,body(original,"nr_sdap_qfi2drb_map_update"),unlocked+"\n"+wrapper)
f=one(f,"int main(void) {","static int prior_sdap_cases(void) {")
f+="\n"+body(s,"nr_sdap_release_drb")+"\n"+(here/"oran_oai_rc_sdap_sync_test.c").read_text()
gen=out/"sync.c"
gen.write_text(f)
subprocess.run(["cc","-std=gnu11","-O1","-g","-Wall","-Wextra","-fsanitize=address,undefined","-fno-omit-frame-pointer","-fno-pie","-no-pie","-pthread",str(gen),"-o",str(out/"sync")],check=True)
log=subprocess.check_output([str(out/"sync")],text=True,timeout=90)
print(log,flush=True)
expected=["mutex_exclusion","concurrent_40000_overrides_60000_reader_iterations","exact_restoration_and_isolation","release_lookup","invalid_read"]
cases=[l.split()[-1] for l in log.splitlines() if l.startswith("OAI_RC_SDAP_SYNC_CASE ")]
if cases!=expected or log.splitlines().count("OAI_RC_SDAP_SYNC_COMPONENT_PASS")!=1:
    raise RuntimeError("missing sync proof")
p.write_text(s)
h.write_text(header)
data={"status":"OAI_RC_SDAP_SYNC_COMPONENT_PASS","pin":PIN,"source_sha256":hashlib.sha256(s.encode()).hexdigest(),"header_sha256":hashlib.sha256(header.encode()).hexdigest(),"extracted_mapping_component":True,"concurrent_read_write_fixture":True,"cases":cases,"full_oai_build":False,"entity_lifetime_qualified":False,"rrc_owner_qualified":False,"thread_sanitizer_qualified":False,"live_rc":False,"production_decision":"NO_GO"}
(out/"receipt.json").write_text(json.dumps(data,indent=2)+"\n")
print(json.dumps(data))
