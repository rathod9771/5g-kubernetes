#!/usr/bin/env python3
"""Extract and exercise exact pinned OAI gNB SDAP mapping functions, not an E2 runtime."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

old,new,out=map(Path,sys.argv[1:])
out.mkdir(parents=True,exist_ok=True)
pins=["4941f44043e6dcec81b2041e83dbae4bee6f737d","31eb466a7d598a7f0a8850b0a7405dca16290b9a"]
def require(v,msg):
    if not v: raise RuntimeError(msg)
for root,pin in zip((old,new),pins):
    require(subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()==pin,"Source pin mismatch")
def body(src,name):
    pattern=r"(?m)^(?:static )?(?:void|int|bool|sm_ag_if_ans_t|nr_sdap_entity_t \*)\s*"+re.escape(name)+r"\([^;]*?\)\s*\n\{[\s\S]*?^\}"
    matches=re.findall(pattern,src)
    require(len(matches)==1,"Function extraction drift: "+name)
    return matches[0]
def read(root,p): return (root/p).read_text()
rc="openair2/E2AP/RAN_FUNCTION/O-RAN/ran_func_rc.c"
rrc="openair2/RRC/NR/rrc_gNB_radio_bearers.c"
e1="openair2/LAYER2/nr_pdcp/cucp_cuup_handler.c"
ng="openair2/RRC/NR/rrc_gNB_NGAP.c"
sd="openair2/SDAP/nr_sdap/nr_sdap_entity.c"
for root in (old,new):
    callback=body(read(root,rc),"write_ctrl_rc_sm")
    require("ctrl_act_id == 2" in callback and "return ans;" in callback and "printf" in callback,"RC callback drift")
    require(not any(x in callback for x in ("nr_sdap_","itti_send","bearer_context","rrc_gNB_")),"Callback has changed; reassess actual effect")
require("only 1 Qos flow supported" in read(old,rrc),"Old RRC limitation drift")
require("can only handle one QoS Flow per DRB" in read(old,e1),"Old CU-UP limitation drift")
require("only 1 Qos flow supported" not in read(new,rrc),"New RRC version still restricted")
require("nr_sdap_entity_update_qos_flows(" in read(new,e1),"E1-to-SDAP path missing")
require("nr_rrc_override_flow_mapping_info" in read(new,ng),"RRC flow mapping path missing")
raw=read(new,sd)
names=["nr_sdap_qfi2drb_map_add","nr_sdap_qfi2drb_map_del","nr_sdap_qfi2drb","nr_sdap_add_qos_flows_to_drb","nr_sdap_rm_qos_flows_from_drb","nr_sdap_qfi2drb_map_update","nr_sdap_get_entity","nr_sdap_entity_update_qos_flows"]
parts=[body(raw,name) for name in names]
# Minimal host fixture: actual mapping functions and actual table fields,
# mocked logging and unused UE control-PDU path only. No full OAI ABI claim.
fixture=r'''
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#define LOG_D(...) ((void)0)
#define LOG_I(...) ((void)0)
#define LOG_W(...) ((void)0)
#define LOG_E(...) ((void)0)
#define DevAssert(x) assert(x)
#define AssertFatal(x,...) assert(x)
#define SDAP_MAX_QFI 64
#define MAX_DRBS_PER_UE 32
#define SDAP_NO_MAPPING_RULE 0
#define SDAP_MAP_RULE_EMPTY 0
#define NO_SDAP_HEADER 0
typedef unsigned long ue_id_t;
typedef enum { SDAP_UL_TX=1, SDAP_UL_RX=2, SDAP_DL_TX=4, SDAP_DL_RX=8 } sdap_role_t;
typedef struct { int drb_id; int entity_role; } qfi2drb_t;
typedef struct { int pdusession_id,drb_id,role; bool defaultDRB;
  long mappedQFIs2Add[64]; uint8_t mappedQFIs2AddCount;
  long mappedQFIs2Release[64]; uint8_t mappedQFIs2ReleaseCount;
} sdap_config_t;
typedef struct nr_sdap_entity_s nr_sdap_entity_t;
struct nr_sdap_entity_s {
  ue_id_t ue_id; int default_drb; bool is_gnb,enable_sdap; int pdusession_id;
  qfi2drb_t qfi2drb_table[64];
  void (*qfi2drb_map_update)(nr_sdap_entity_t*,const sdap_config_t*);
  void (*qfi2drb_map_delete)(nr_sdap_entity_t*,uint8_t);
  void (*qfi2drb_map_add)(nr_sdap_entity_t*,uint8_t,uint8_t,uint8_t);
  int (*qfi2drb_map)(nr_sdap_entity_t*,uint8_t);
  nr_sdap_entity_t *next_entity;
};
static struct { nr_sdap_entity_t *sdap_entity_llist; } sdap_info;
static void nr_sdap_ue_control_pdu_config(nr_sdap_entity_t *e,ue_id_t u,const sdap_config_t *s) {
  (void)e;(void)u;(void)s; abort(); /* gNB fixture must never call UE stub */
}
'''
tests=r'''
static void init(nr_sdap_entity_t *e,ue_id_t id,int session) {
  *e=(nr_sdap_entity_t){.ue_id=id,.pdusession_id=session,.default_drb=1,.is_gnb=true,.enable_sdap=true,
    .qfi2drb_map_update=nr_sdap_qfi2drb_map_update,.qfi2drb_map_delete=nr_sdap_qfi2drb_map_del,
    .qfi2drb_map_add=nr_sdap_qfi2drb_map_add,.qfi2drb_map=nr_sdap_qfi2drb};
}
static void set(nr_sdap_entity_t *e,int d,const uint8_t *q,int n) {
  nr_sdap_entity_update_qos_flows(e->ue_id,e->pdusession_id,d,q,n);
}
static void verify(nr_sdap_entity_t *e,int q,int d) {
  assert(e->qfi2drb_table[q].drb_id==d);
  assert(e->qfi2drb_map(e,q)==(d?d:e->default_drb));
  assert(e->qfi2drb_table[q].entity_role==(d?(SDAP_UL_RX|SDAP_DL_TX):0));
}
int main(void) {
  nr_sdap_entity_t a,b,c;
  init(&a,101,1);init(&b,101,2);init(&c,102,1);
  a.next_entity=&b;b.next_entity=&c;sdap_info.sdap_entity_llist=&a;
  const uint8_t one[]={5,7},two[]={9},moved[]={7,9},keep[]={5};
  set(&a,1,one,2);set(&a,2,two,1);
  set(&b,1,one,2);set(&c,1,one,2);
  verify(&a,5,1);verify(&a,7,1);verify(&a,9,2);
  qfi2drb_t snapshot[64];memcpy(snapshot,a.qfi2drb_table,sizeof(snapshot));
  qfi2drb_t other_b[64],other_c[64];memcpy(other_b,b.qfi2drb_table,sizeof(other_b));memcpy(other_c,c.qfi2drb_table,sizeof(other_c));
  puts("OAI_SDAP_CASE baseline");
  set(&a,2,moved,2);set(&a,1,keep,1);
  verify(&a,5,1);verify(&a,7,2);verify(&a,9,2);
  puts("OAI_SDAP_CASE remap");
  set(&a,1,one,2);set(&a,2,two,1);
  assert(memcmp(snapshot,a.qfi2drb_table,sizeof(snapshot))==0);
  puts("OAI_SDAP_CASE reversal");
  assert(memcmp(other_b,b.qfi2drb_table,sizeof(other_b))==0);
  assert(memcmp(other_c,c.qfi2drb_table,sizeof(other_c))==0);
  puts("OAI_SDAP_CASE session_and_ue_isolation");
  set(&a,1,keep,1);verify(&a,7,0);verify(&a,5,1);verify(&a,9,2);
  puts("OAI_SDAP_CASE removal_and_default_fallback");
  set(&a,1,one,2);assert(memcmp(snapshot,a.qfi2drb_table,sizeof(snapshot))==0);
  nr_sdap_entity_update_qos_flows(999,1,2,moved,2);
  assert(memcmp(snapshot,a.qfi2drb_table,sizeof(snapshot))==0);
  puts("OAI_SDAP_CASE unknown_ue_no_mutation");
  return 0;
}
'''
p=out/"sdap_component.c"
p.write_text(fixture+"\n"+"\n\n".join(parts)+"\n"+tests)
subprocess.run(["cc","-std=c11","-O1","-g","-Wall","-Wextra","-fsanitize=address,undefined","-fno-omit-frame-pointer","-fno-pie","-no-pie",str(p),"-o",str(out/"sdap_component")],check=True)
run=subprocess.check_output([str(out/"sdap_component")],text=True)
print(run,flush=True)
expected=["baseline","remap","reversal","session_and_ue_isolation","removal_and_default_fallback","unknown_ue_no_mutation"]
require(run.splitlines()==["OAI_SDAP_CASE "+x for x in expected],"Incomplete component proof")
receipt={"status":"OAI_W25_EXTRACTED_SDAP_MAPPING_REVERSAL_PASS","source_pins":pins,
         "source_hashes":{root.name:{path:hashlib.sha256((root/path).read_bytes()).hexdigest() for path in (rc,rrc,e1,ng,sd)} for root in (old,new)},
         "extracted_functions":{name:hashlib.sha256(part.encode()).hexdigest() for name,part in zip(names,parts)},
         "cases":expected,"native_extracted_component":True,"full_oai_build":False,"live_e2_control":False,
         "cu_cp_rrc_e1_transaction":False,"ue_end_marker_qualified":False,"production_decision":"NO_GO"}
(out/"receipt.json").write_text(json.dumps(receipt,indent=2)+"\n")
print(json.dumps(receipt),flush=True)
