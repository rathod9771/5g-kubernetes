#!/usr/bin/env python3
"""Pinned SDAP list/ref lifetime overlay; gNB SA component qualification only."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
root,fixture,out=map(Path,sys.argv[1:])
out.mkdir(parents=True,exist_ok=True)
here=Path(__file__).resolve().parent
pin="31eb466a7d598a7f0a8850b0a7405dca16290b9a"
if subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()!=pin:
    raise RuntimeError("source pin mismatch")
p=root/"openair2/SDAP/nr_sdap/nr_sdap_entity.c"
h=p.with_suffix(".h")
d=p.with_name("nr_sdap.c")
s,header,packet=p.read_text(),h.read_text(),d.read_text()
def one(s,a,b):
    if s.count(a)!=1: raise RuntimeError("anchor drift: "+a[:120])
    return s.replace(a,b,1)
def body(src,name):
    pattern=r"(?m)^(?:static )?(?:void|int|bool|nr_sdap_entity_t \*)\s*"+re.escape(name)+r"\([^;]*?\)\s*\n\{[\s\S]*?^\}"
    matches=re.findall(pattern,src)
    if len(matches)!=1: raise RuntimeError("function drift: "+name)
    return matches[0]
# Require previously qualified mapping overlay. No raw-pointer lifetime claim.
if "static pthread_mutex_t oran_rc_gnb_map_mutex" not in s:
    raise RuntimeError("mapping overlay required first")
old=body(s,"nr_sdap_get_entity")
helpers=r'''
/* List lock protects publication, unlink and refs. Never held across PDCP,
 * GTP-U, TUN cancellation/join or cleanup. The gNB SA add path is the
 * exception for local allocation/mapping only (list -> map lock).
 * Legacy raw lookup users still require external lifetime serialization. */
static pthread_mutex_t oran_rc_list_mutex=PTHREAD_MUTEX_INITIALIZER;
static uint64_t oran_rc_next_generation;
static void oran_rc_list_lock(void)
{
  int rc=pthread_mutex_lock(&oran_rc_list_mutex);
  AssertFatal(rc==0,"SDAP list lock failed: %d\n",rc);
}
static void oran_rc_list_unlock(void)
{
  int rc=pthread_mutex_unlock(&oran_rc_list_mutex);
  AssertFatal(rc==0,"SDAP list unlock failed: %d\n",rc);
}
static nr_sdap_entity_t *oran_rc_lookup_locked(ue_id_t ue_id,int session)
{
  for(nr_sdap_entity_t *e=sdap_info.sdap_entity_llist;e;e=e->next_entity)
    if(e->ue_id==ue_id && e->pdusession_id==session) return e;
  return NULL;
}
static void oran_rc_publish_locked(nr_sdap_entity_t *e)
{
  AssertFatal(e && !e->oran_rc_refs && !e->oran_rc_retired,"invalid SDAP publication\n");
  AssertFatal(oran_rc_next_generation!=UINT64_MAX,"SDAP generation exhausted\n");
  e->oran_rc_refs=1; /* list owner */
  e->oran_rc_generation=++oran_rc_next_generation;
  e->next_entity=sdap_info.sdap_entity_llist;
  sdap_info.sdap_entity_llist=e;
}
nr_sdap_entity_t *nr_sdap_get_entity(ue_id_t ue_id,int pdusession_id)
{
  oran_rc_list_lock();
  nr_sdap_entity_t *e=oran_rc_lookup_locked(ue_id,pdusession_id);
  oran_rc_list_unlock();
  return e; /* legacy borrowed pointer only */
}
nr_sdap_entity_t *nr_sdap_rc_acquire_entity(ue_id_t ue_id,int session)
{
  oran_rc_list_lock();
  nr_sdap_entity_t *e=oran_rc_lookup_locked(ue_id,session);
  if(e){
    AssertFatal(!e->oran_rc_retired && e->oran_rc_refs>0 && e->oran_rc_refs<UINT_MAX,"invalid SDAP reference\n");
    e->oran_rc_refs++;
  }
  oran_rc_list_unlock();
  return e;
}
void nr_sdap_rc_release_entity(nr_sdap_entity_t *e)
{
  if(!e)return;
  oran_rc_list_lock();
  AssertFatal(e->oran_rc_refs>0,"SDAP reference underflow\n");
  bool last=--e->oran_rc_refs==0;
  AssertFatal(!last || e->oran_rc_retired,"active entity lost list owner\n");
  oran_rc_list_unlock();
  if(last)free(e);
}
static nr_sdap_entity_t *oran_rc_unlink_locked(ue_id_t ue_id,int session,bool all_sessions)
{
  nr_sdap_entity_t *removed=NULL;
  nr_sdap_entity_t **link=&sdap_info.sdap_entity_llist;
  while(*link){
    nr_sdap_entity_t *e=*link;
    if(e->ue_id!=ue_id || (!all_sessions && e->pdusession_id!=session)){
      link=&e->next_entity;continue;
    }
    *link=e->next_entity;
    e->oran_rc_retired=true;
    e->next_entity=removed;
    removed=e;
    if(!all_sessions)break;
  }
  return removed;
}
bool nr_sdap_rc_copy_gnb_map_by_id(ue_id_t ue_id,int session,qfi2drb_t out[SDAP_MAX_QFI],
                                  int *default_drb,uint64_t *generation)
{
  if(!out || !default_drb || !generation)return false;
  oran_rc_list_lock();
  nr_sdap_entity_t *e=oran_rc_lookup_locked(ue_id,session);
  bool ok=e && e->is_gnb && nr_sdap_rc_copy_gnb_map(e,out,default_drb);
  if(ok)*generation=e->oran_rc_generation;
  oran_rc_list_unlock();
  return ok;
}
'''
# Place before first addmod use. Remove old lookup body.
s=one(s,old,"")
s=one(s,"static void nr_sdap_add_entity(",helpers+"\nstatic void nr_sdap_add_entity(")
s=one(s,"#include <pthread.h>","#include <pthread.h>\n#include <limits.h>")
s=one(s,"static void nr_sdap_add_entity(const int is_gnb, const ue_id_t ue_id, const sdap_config_t *sdap)",
      "static void nr_sdap_add_entity(const int is_gnb, const ue_id_t ue_id, const sdap_config_t *sdap, bool list_locked)")
s=one(s,"  sdap_entity->next_entity = sdap_info.sdap_entity_llist;\n  sdap_info.sdap_entity_llist = sdap_entity;",
      "  if (!list_locked) oran_rc_list_lock();\n  oran_rc_publish_locked(sdap_entity);\n  if (!list_locked) oran_rc_list_unlock();")
old=body(s,"nr_sdap_addmod_entity")
new=r'''
void nr_sdap_addmod_entity(const int is_gnb, const ue_id_t ue_id, const sdap_config_t *sdap)
{
  if(is_gnb && !IS_SOFTMODEM_NOS1){
    /* gNB SA only: no TUN setup, no external callback in map update. */
    oran_rc_list_lock();
    nr_sdap_entity_t *e=oran_rc_lookup_locked(ue_id,sdap->pdusession_id);
    if(e){
      AssertFatal(e->is_gnb,"mixed SDAP role for one key\n");
      e->qfi2drb_map_update(e,sdap);
    }else{
      nr_sdap_add_entity(is_gnb,ue_id,sdap,true);
    }
    oran_rc_list_unlock();
    return;
  }
  nr_sdap_entity_t *e=nr_sdap_rc_acquire_entity(ue_id,sdap->pdusession_id);
  if(e){
    e->qfi2drb_map_update(e,sdap);
    nr_sdap_rc_release_entity(e);
  }else{
    nr_sdap_add_entity(is_gnb,ue_id,sdap,false);
  }
}
'''
s=one(s,old,new.strip())
# Acquire pins across existing mapping update/release bodies. No wait on refs.
for name,var,lookup,end in (
 ("nr_sdap_release_drb","sdap","nr_sdap_get_entity(ue_id, pdusession_id)",None),
 ("nr_sdap_entity_update_qos_flows","entity","nr_sdap_get_entity(ue_id, pdusession_id)",None)):
    old=body(s,name)
    new=one(old,lookup,"nr_sdap_rc_acquire_entity(ue_id, pdusession_id)")
    new=new[:-1]+"  nr_sdap_rc_release_entity("+var+");\n}"
    s=one(s,old,new)
delete=r'''
static bool oran_rc_delete_entities(ue_id_t ue_id,int session,bool all_sessions)
{
  oran_rc_list_lock();
  nr_sdap_entity_t *removed=oran_rc_unlink_locked(ue_id,session,all_sessions);
  oran_rc_list_unlock();
  bool found=removed!=NULL;
  while(removed){
    nr_sdap_entity_t *next=removed->next_entity;
    /* Retire visibility first; cleanup outside the list lock. The list
     * reference becomes the cleanup reference. Never wait for packet pins. */
    remove_ip_if(removed);
    nr_sdap_rc_release_entity(removed);
    removed=next;
  }
  return found;
}
bool nr_sdap_delete_entity(ue_id_t ue_id,int pdusession_id)
{
  return oran_rc_delete_entities(ue_id,pdusession_id,false);
}
bool nr_sdap_delete_ue_entities(ue_id_t ue_id)
{
  return oran_rc_delete_entities(ue_id,0,true);
}
'''
s=one(s,body(s,"nr_sdap_delete_entity"),delete.strip())
# Delete second ORIGINAL function only (now two occurrences).
matches=re.findall(r"(?m)^bool nr_sdap_delete_ue_entities\([^;]*?\)\n\{[\s\S]*?^\}",s)
if len(matches)!=2 or "entityPtr" not in matches[1]:raise RuntimeError("delete UE anchor drift")
s=one(s,matches[1],"")
header=one(header,"  /* List of entities */","  /* Experimental lifetime metadata, protected by SDAP list mutex. */\n  unsigned oran_rc_refs;\n  bool oran_rc_retired;\n  uint64_t oran_rc_generation;\n\n  /* List of entities */")
anchor="nr_sdap_entity_t *nr_sdap_get_entity(ue_id_t ue_id, int pdusession_id);"
header=one(header,anchor,anchor+"\nnr_sdap_entity_t *nr_sdap_rc_acquire_entity(ue_id_t ue_id,int session);\nvoid nr_sdap_rc_release_entity(nr_sdap_entity_t *e);\nbool nr_sdap_rc_copy_gnb_map_by_id(ue_id_t ue_id,int session,qfi2drb_t out[SDAP_MAX_QFI],int *default_drb,uint64_t *generation);")
# Packet paths retain a reference until callbacks return, without holding list lock.
old_lookup="sdap_entity = nr_sdap_get_entity(ue_id, pdusession_id);"
if packet.count(old_lookup)!=2:raise RuntimeError("packet lookup drift")
packet=packet.replace(old_lookup,"sdap_entity = nr_sdap_rc_acquire_entity(ue_id, pdusession_id);")
packet=one(packet,"  return sdap_entity->tx_entity(sdap_entity,","  bool ret = sdap_entity->tx_entity(sdap_entity,")
packet=one(packet,"                                rqi);\n}","                                rqi);\n  nr_sdap_rc_release_entity(sdap_entity);\n  return ret;\n}")
packet=one(packet,"                         size);\n}","                         size);\n  nr_sdap_rc_release_entity(sdap_entity);\n}")
# Test exact list/ref/unlink/readback/deletion helpers with heap entities and
# existing source-extracted mapping functions; mocked cleanup, no packet ABI.
f=fixture.read_text()
f=f.split("/* Fixed-lifetime SDAP entities.",1)[0]
f=one(f,"#include <errno.h>","#include <errno.h>\n#include <limits.h>")
f=one(f,"  nr_sdap_entity_t *next_entity;","  unsigned oran_rc_refs; bool oran_rc_retired; uint64_t oran_rc_generation;\n  nr_sdap_entity_t *next_entity;")
old_get=body(f,"nr_sdap_get_entity")
f=one(f,old_get,helpers)
for name in ("nr_sdap_release_drb","nr_sdap_entity_update_qos_flows"):
    f=one(f,body(f,name),body(s,name))
# Earlier fixture baseline uses stack entities without list ownership;
# do not invoke that baseline after replacing lookup/release functions.
f+="\nstatic atomic_uint cleanups;\nstatic void remove_ip_if(nr_sdap_entity_t *e){assert(e);atomic_fetch_add(&cleanups,1);}\n"+delete+"\n"+(here/"oran_oai_rc_sdap_lifetime_test.c").read_text()
gen=out/"lifetime.c"
gen.write_text(f)
subprocess.run(["cc","-std=gnu11","-O1","-g","-Wall","-Wextra","-fsanitize=address,undefined","-fno-omit-frame-pointer","-fno-pie","-no-pie","-pthread",str(gen),"-o",str(out/"lifetime")],check=True)
log=subprocess.check_output([str(out/"lifetime")],text=True,timeout=90)
print(log,flush=True)
expected="empty_delete pin_survives_unlink generation_reuse retired_pin_isolation release_while_pinned multi_session_unlink concurrent_recreate_snapshot cleanup_count".split()
cases=[l.split()[-1] for l in log.splitlines() if l.startswith("OAI_RC_SDAP_LIFETIME_CASE ")]
if cases!=expected or log.splitlines().count("OAI_RC_SDAP_LIFETIME_COMPONENT_PASS")!=1:raise RuntimeError("lifetime evidence mismatch")
for path,content in ((p,s),(h,header),(d,packet)):path.write_text(content)
data={"status":"OAI_RC_SDAP_LIFETIME_COMPONENT_PASS","pin":pin,"cases":cases,"source_sha256":{str(path.relative_to(root)):hashlib.sha256(content.encode()).hexdigest() for path,content in ((p,s),(h,header),(d,packet))},"gNB_SA_component":True,"mocked_cleanup":True,"full_oai_build":False,"actual_packet_callbacks_qualified":False,"legacy_raw_pointer_lifetime_qualified":False,"TUN_lifetime_qualified":False,"rrc_owner_qualified":False,"live_rc":False,"production_decision":"NO_GO"}
(out/"receipt.json").write_text(json.dumps(data,indent=2)+"\n")
print(json.dumps(data),flush=True)
