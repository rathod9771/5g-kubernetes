#!/usr/bin/env python3
"""Pinned OAI UE SDAP remapping/end-marker component; never deploys or mutates live UE."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

PIN="31eb466a7d598a7f0a8850b0a7405dca16290b9a"
SD="openair2/SDAP/nr_sdap/nr_sdap_entity.c"
HDR="openair2/SDAP/nr_sdap/nr_sdap_entity.h"
RRC="openair2/RRC/NR_UE/rrc_UE.c"
NAMES=("nr_sdap_qfi2drb_map_add","nr_sdap_qfi2drb_map_del","nr_sdap_qfi2drb",
       "nr_sdap_construct_ctrl_pdu","nr_sdap_map_ctrl_pdu","nr_sdap_submit_ctrl_pdu",
       "nr_sdap_ue_control_pdu_config","nr_sdap_add_qos_flows_to_drb",
       "nr_sdap_rm_qos_flows_from_drb","nr_sdap_qfi2drb_map_update")

def need(ok,msg):
    if not ok: raise ValueError(msg)

def body(s,name):
    pattern=r"(?m)^(?:static )?(?:void|int|nr_sdap_ul_hdr_t)\s+"+name+r"\([^;]*?\)\s*\{[\s\S]*?^\}"
    cases=re.findall(pattern,s)
    need(len(cases)==1,"function extraction drift "+name)
    return cases[0]

FIXTURE=r'''
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#define LOG_D(...) ((void)0)
#define LOG_I(...) ((void)0)
#define LOG_W(...) ((void)0)
#define LOG_E(...) ((void)0)
#define AssertFatal(x,...) assert(x)
#define SDAP_MAX_QFI 64
#define MAX_DRBS_PER_UE 32
#define SDAP_NO_MAPPING_RULE 0
#define SDAP_MAP_RULE_EMPTY 0
#define SDAP_HDR_UL_CTRL_PDU 0
#define SDAP_CTRL_PDU_MAP_DEF_DRB 0
#define SDAP_CTRL_PDU_MAP_RULE_DRB 1
#define NO_SDAP_HEADER 0
typedef unsigned long ue_id_t;
typedef long NR_QFI_t;
'''
ENTITY=r'''
typedef struct nr_sdap_entity_s nr_sdap_entity_t;
struct nr_sdap_entity_s {
   ue_id_t ue_id; int default_drb; bool is_gnb,enable_sdap; int pdusession_id;
   qfi2drb_t qfi2drb_table[SDAP_MAX_QFI];
   void (*qfi2drb_map_update)(nr_sdap_entity_t*,const sdap_config_t*);
   void (*qfi2drb_map_delete)(nr_sdap_entity_t*,uint8_t);
   void (*qfi2drb_map_add)(nr_sdap_entity_t*,uint8_t,uint8_t,uint8_t);
   int (*qfi2drb_map)(nr_sdap_entity_t*,uint8_t);
   nr_sdap_ul_hdr_t (*sdap_construct_ctrl_pdu)(uint8_t);
   int (*sdap_map_ctrl_pdu)(nr_sdap_entity_t*,int,uint8_t);
   void (*sdap_submit_ctrl_pdu)(ue_id_t,int,nr_sdap_ul_hdr_t);
};
struct marker {ue_id_t ue; int drb; uint8_t qfi,r,dc;};
static struct marker markers[16];
static int nmarkers;
void nr_pdcp_submit_sdap_ctrl_pdu(ue_id_t id,int drb,nr_sdap_ul_hdr_t p)
{
   assert(nmarkers < 16);
   markers[nmarkers++]=(struct marker){id,drb,p.QFI,p.R,p.DC};
}
'''
TESTS=r'''
static void init(nr_sdap_entity_t *e,ue_id_t id,int session)
{
   *e=(nr_sdap_entity_t){.ue_id=id,.pdusession_id=session,.default_drb=1,.is_gnb=false,.enable_sdap=true,
     .qfi2drb_map_update=nr_sdap_qfi2drb_map_update,.qfi2drb_map_delete=nr_sdap_qfi2drb_map_del,
     .qfi2drb_map_add=nr_sdap_qfi2drb_map_add,.qfi2drb_map=nr_sdap_qfi2drb,
     .sdap_construct_ctrl_pdu=nr_sdap_construct_ctrl_pdu,.sdap_map_ctrl_pdu=nr_sdap_map_ctrl_pdu,
     .sdap_submit_ctrl_pdu=nr_sdap_submit_ctrl_pdu};
   int ds[]={0,1,2,2,3};
   for(int q=1;q<=4;q++) e->qfi2drb_map_add(e,q,ds[q],SDAP_UL_TX|SDAP_DL_RX);
   nmarkers=0;
}
static void delta(nr_sdap_entity_t *e,int drb,int add,int release)
{
   sdap_config_t s={.pdusession_id=e->pdusession_id,.drb_id=drb,.role=SDAP_UL_TX|SDAP_DL_RX};
   if(add){s.mappedQFIs2Add[0]=add;s.mappedQFIs2AddCount=1;}
   if(release){s.mappedQFIs2Release[0]=release;s.mappedQFIs2ReleaseCount=1;}
   e->qfi2drb_map_update(e,&s);
}
static void marker(int i,ue_id_t ue,int drb,int q)
{
   assert(i<nmarkers && markers[i].ue==ue && markers[i].drb==drb &&
          markers[i].qfi==q && markers[i].r==0 && markers[i].dc==0);
}
static void map(nr_sdap_entity_t *e,int q,int drb)
{
   assert(e->qfi2drb_table[q].drb_id==drb);
   assert(e->qfi2drb_table[q].entity_role==(drb?(SDAP_UL_TX|SDAP_DL_RX):0));
   assert(e->qfi2drb_map(e,q)==(drb?drb:e->default_drb));
}
int main(void)
{
   nr_sdap_entity_t a,b,c;
   init(&a,101,1);init(&b,101,2);init(&c,102,1);
   qfi2drb_t before[64],other1[64],other2[64];
   memcpy(before,a.qfi2drb_table,sizeof(before));
   memcpy(other1,b.qfi2drb_table,sizeof(other1));memcpy(other2,c.qfi2drb_table,sizeof(other2));
   delta(&a,3,2,0);map(&a,2,3);map(&a,1,1);map(&a,3,2);map(&a,4,3);
   assert(nmarkers==1);marker(0,101,2,2);
   for(int i=0;i<64;i++) if(i!=2) assert(!memcmp(&before[i],&a.qfi2drb_table[i],sizeof(before[i])));
   puts("OAI_UE_SDAP_CASE forward_target_add_old_drb_marker");
   delta(&a,3,2,0);assert(nmarkers==1);map(&a,2,3);
   puts("OAI_UE_SDAP_CASE duplicate_add_no_extra_marker");
   delta(&a,2,2,0);assert(nmarkers==2);marker(1,101,3,2);
   assert(!memcmp(before,a.qfi2drb_table,sizeof(before)));
   puts("OAI_UE_SDAP_CASE reverse_target_add_exact_restoration");
   assert(!memcmp(other1,b.qfi2drb_table,sizeof(other1)) && !memcmp(other2,c.qfi2drb_table,sizeof(other2)));
   puts("OAI_UE_SDAP_CASE unrelated_ue_session_isolation");
   init(&a,101,1);
   delta(&a,3,2,0);delta(&a,2,0,2);
   map(&a,2,0);assert(nmarkers==1);marker(0,101,2,2);
   puts("OAI_UE_SDAP_CASE destination_add_then_source_release_erases_mapping");
   init(&a,101,1);
   delta(&a,2,0,2);map(&a,2,0);assert(nmarkers==0);
   delta(&a,3,2,0);map(&a,2,3);assert(nmarkers==1);marker(0,101,1,2);
   puts("OAI_UE_SDAP_CASE source_release_then_add_wrong_default_marker");
   init(&a,101,1);
   delta(&a,3,2,2);map(&a,2,0);assert(nmarkers==1);marker(0,101,2,2);
   puts("OAI_UE_SDAP_CASE simultaneous_add_release_erases_mapping");
   return 0;
}
'''
CASES=("forward_target_add_old_drb_marker","duplicate_add_no_extra_marker",
       "reverse_target_add_exact_restoration","unrelated_ue_session_isolation",
       "destination_add_then_source_release_erases_mapping","source_release_then_add_wrong_default_marker",
       "simultaneous_add_release_erases_mapping")

def qualify(raw,header,rrc,out):
    need("nr_reconfigure_sdap_entity(sdap_Config, ue_rrc->ue_id, sdap_Config->pdu_Session, DRB_id);" in rrc,
         "UE existing-DRB reconfiguration route changed")
    need("nr_rrc_ue_process_RadioBearerConfig(rrc, ie->radioBearerConfig);" in rrc,"RRC UE route changed")
    need("sdap_entity->qfi2drb_map_update(sdap_entity, &sdap);" in raw,"UE SDAP dispatch changed")
    types=re.findall(r"(?ms)^typedef struct nr_sdap_ul_hdr_s \{.*?^\} sdap_config_t;",header)
    need(len(types)==1,"SDAP header types drift")
    extracts=[body(raw,name) for name in NAMES]
    # Exact upstream header fragments and function bodies; simplified entity and mock PDCP boundary.
    out.mkdir(parents=True,exist_ok=True)
    generated=out/"ue_sdap_delta.c"
    generated.write_text(FIXTURE+types[0]+ENTITY+"\n"+"\n\n".join(extracts)+"\n"+TESTS)
    binary=out/"ue_sdap_delta"
    subprocess.run(["cc","-std=c11","-O1","-g","-Wall","-Wextra","-fsanitize=address,undefined",
                    "-fno-omit-frame-pointer","-fno-pie","-no-pie",str(generated),"-o",str(binary)],check=True)
    result=subprocess.check_output([str(binary)],text=True,timeout=15)
    need(result.splitlines()==["OAI_UE_SDAP_CASE "+x for x in CASES],"case evidence mismatch")
    print(result,flush=True)
    receipt={"status":"OAI_PINNED_UE_SDAP_DELTA_COMPONENT_PASS","source_pin":PIN,
             "source_hashes":{p:hashlib.sha256(s.encode()).hexdigest() for p,s in [(SD,raw),(HDR,header),(RRC,rrc)]},
             "cases":CASES,"target_only_add_candidate":True,"end_marker_pdcp_boundary_mocked":True,
             "negative_ordering_behavior_reproduced":True,"actual_ue_image_equivalence":False,
             "rrc_encoding_qualified":False,"full_ue_build":False,"live_rc":False,
             "formal_conformance":False,"production_decision":"NO_GO"}
    (out/"receipt.json").write_text(json.dumps(receipt,indent=2)+"\n")
    print(json.dumps(receipt),flush=True)

def main():
    root,out=map(Path,sys.argv[1:])
    need(subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()==PIN,"upstream pin")
    need(not subprocess.check_output(["git","-C",str(root),"status","--porcelain"],text=True).strip(),"dirty upstream")
    qualify((root/SD).read_text(),(root/HDR).read_text(),(root/RRC).read_text(),out)
if __name__=="__main__": main()
