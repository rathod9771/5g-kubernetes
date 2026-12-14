#!/usr/bin/env python3
"""Stage 28C4A: source-extracted RRC/E1/SDAP composition, not live RC."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

PIN="31eb466a7d598a7f0a8850b0a7405dca16290b9a"
root,sdap_fixture,out=map(Path,sys.argv[1:])
out.mkdir(parents=True,exist_ok=True)
def require(condition,message):
    if not condition:
        raise RuntimeError(message)
require(subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()==PIN,"wrong source pin")
ng=root/"openair2/RRC/NR/rrc_gNB_NGAP.c"
rc=root/"openair2/E2AP/RAN_FUNCTION/O-RAN/ran_func_rc.c"
up=root/"openair2/LAYER2/nr_pdcp/cucp_cuup_handler.c"
def extract(src,name):
    pattern=r"(?m)^static (?:void|qos_flow_to_setup_t|DRB_nGRAN_to_mod_t \*)\s*"+re.escape(name)+r"\([^;]*?\)\s*\n\{[\s\S]*?^\}"
    matches=re.findall(pattern,src)
    require(len(matches)==1,"source drift "+name)
    return matches[0]
ng_text=ng.read_text()
names=["fill_e1_qos_flow_to_setup","nr_rrc_override_flow_mapping_info"]
functions=[extract(ng_text,n) for n in names]
# Extract the actual positive-count CU-UP mapping body, without unrelated PDCP operations.
source=up.read_text()
start=source.index("      if (to_modif->numQosFlowsMod > 0) {")
end=source.index("\n      if (to_modif->pdcp_config",start)
cuup=source[start:end].strip()
require(cuup.endswith("}") and "nr_sdap_entity_update_qos_flows(req->gNB_cu_up_ue_id," in cuup,"CU-UP mapping drift")
callback=rc.read_text().split("sm_ag_if_ans_t write_ctrl_rc_sm(void const* data)",1)[1].split("\nbool read_rc_sm",1)[0]
require("ctrl_act_id == 2" in callback and "return ans;" in callback and not any(x in callback for x in ("itti_send","nr_sdap_","bearer_context","rrc_gNB_")),"RC callback changed; reassess")
# Use the exact generated prior component and its real SDAP functions.
fixture=sdap_fixture.read_text()
require(fixture.count("int main(void) {")==1,"unexpected SDAP fixture")
fixture=fixture.replace("int main(void) {","static int prior_sdap_cases(void) {",1)
types=r'''
#define E1AP_MAX_NUM_QOS_FLOWS 64
#define NON_DYNAMIC 0
#define DYNAMIC 1
#define NR_RRC 0
typedef struct { int priority_level,pre_emp_capability,pre_emp_vulnerability; } qos_arp_t;
typedef struct { int fiveQI; int *qos_priority; } non_dynamic_5qi_t;
typedef struct { int *fiveQI; int qos_priority,packet_delay_budget; struct {int scalar,exponent;} per; } dynamic_5qi_t;
typedef struct { int qfi,fiveQI_type; qos_arp_t arp;
 struct {non_dynamic_5qi_t non_dynamic; dynamic_5qi_t dynamic;} qos_characteristics;
} pdusession_level_qos_parameter_t;
typedef struct { int priority_level,preemption_capability,preemption_vulnerability; } ngran_allocation_retention_priority_t;
typedef struct {int qos_type; struct {int fiveqi,qos_priority_level;} non_dynamic;
 struct {int fiveqi,qos_priority_level,packet_delay_budget; struct {int per_scalar,per_exponent;} packet_error_rate;} dynamic;
} qos_characteristics_t;
typedef struct {int qfi; struct {ngran_allocation_retention_priority_t alloc_reten_priority; qos_characteristics_t qos_characteristics;} qos_params;} qos_flow_to_setup_t;
typedef struct {int drb_id; pdusession_level_qos_parameter_t qos;} nr_rrc_qos_t;
typedef struct {size_t count; nr_rrc_qos_t items[64];} seq_fixture_t;
#define FOR_EACH_SEQ_ARR(T, v, a) for (T v=(a)->items; v<(a)->items+(a)->count; ++v)
typedef struct {seq_fixture_t qos;} pdusession_t;
typedef struct {long id; int numQosFlowsMod; qos_flow_to_setup_t qosFlows[64];} DRB_nGRAN_to_mod_t;
typedef struct {long id; int numQosFlowSetup; struct {int qfi;} qosFlows[64];} DRB_nGRAN_modified_t;
typedef struct {int gNB_cu_up_ue_id;} req_fixture_t;
typedef struct {long sessionId;} pdu_fixture_t;
'''
test=r'''
/* Experimental precondition planner: only existing nonempty DRBs, same session,
 * no default-flow remap, no incomplete transaction or concurrent mutation.
 * All upstream calls below execute in a single-threaded native fixture. */
static bool plan(pdusession_t *s,int qfi,int target,int default_qfi,int *old) {
  if(qfi<1||qfi>63||target<1||target>32||qfi==default_qfi) return false;
  nr_rrc_qos_t *found=NULL;
  int source_count=0,target_count=0;
  for(size_t i=0;i<s->qos.count;i++){
    nr_rrc_qos_t *q=&s->qos.items[i];
    if(q->qos.qfi==qfi){if(found)return false;found=q;}
    if(q->drb_id==target)target_count++;
  }
  if(!found||found->drb_id==target||!target_count)return false;
  for(size_t i=0;i<s->qos.count;i++)if(s->qos.items[i].drb_id==found->drb_id)source_count++;
  if(source_count<2)return false; /* empty DRB removal/recreation not supported */
  *old=found->drb_id;
  found->drb_id=target;
  return true;
}
static void apply(const DRB_nGRAN_to_mod_t *to_modif,int ue,int session,DRB_nGRAN_modified_t *modified) {
  req_fixture_t r={.gNB_cu_up_ue_id=ue}; const req_fixture_t *req=&r;
  pdu_fixture_t p={.sessionId=session}; const pdu_fixture_t *req_pdu_mod=&p;
  modified->id=to_modif->id;
'''
end=r'''
}
static void compose(pdusession_t *s,int source,int target,int ue,int session) {
  DRB_nGRAN_to_mod_t a={.id=source},b={.id=target};
  DRB_nGRAN_modified_t ar={0},br={0};
  nr_rrc_override_flow_mapping_info(&a,source,s);
  nr_rrc_override_flow_mapping_info(&b,target,s);
  assert(a.numQosFlowsMod>0 && b.numQosFlowsMod>0);
  apply(&a,ue,session,&ar); apply(&b,ue,session,&br);
  assert(ar.numQosFlowSetup==a.numQosFlowsMod && br.numQosFlowSetup==b.numQosFlowsMod);
  for(int i=0;i<a.numQosFlowsMod;i++)assert(ar.qosFlows[i].qfi==a.qosFlows[i].qfi);
  for(int i=0;i<b.numQosFlowsMod;i++)assert(br.qosFlows[i].qfi==b.qosFlows[i].qfi);
}
int main(void) {
  assert(prior_sdap_cases()==0);
  nr_sdap_entity_t a,b,c;
  init(&a,101,1);init(&b,101,2);init(&c,102,1);
  a.next_entity=&b;b.next_entity=&c;sdap_info.sdap_entity_llist=&a;
  const uint8_t q1[]={1,3},q2[]={2,4};
  set(&a,1,q1,2);set(&a,2,q2,2);set(&b,1,q1,2);set(&c,2,q2,2);
  pdusession_t s={.qos={.count=4}};
  for(int i=0;i<4;i++){
    s.qos.items[i].qos.qfi=i+1;
    s.qos.items[i].qos.fiveQI_type=NON_DYNAMIC;
    s.qos.items[i].qos.qos_characteristics.non_dynamic.fiveQI=(i%2)?1:9;
    s.qos.items[i].drb_id=(i%2)?2:1;
  }
  qfi2drb_t orig[64],other1[64],other2[64];
  memcpy(orig,a.qfi2drb_table,sizeof(orig));
  memcpy(other1,b.qfi2drb_table,sizeof(other1));memcpy(other2,c.qfi2drb_table,sizeof(other2));
  pdusession_t old_s=s;
  int old=0;
  assert(!plan(&s,1,2,1,&old)); /* default */
  assert(!plan(&s,64,2,1,&old)); /* invalid QFI */
  assert(!plan(&s,55,2,1,&old)); /* unknown flow */
  assert(!plan(&s,2,3,1,&old)); /* unknown DRB */
  assert(!plan(&s,2,2,1,&old)); /* no-op */
  assert(memcmp(&s,&old_s,sizeof(s))==0);
  puts("OAI_RC_E1_CASE rejects_without_mutation");
  assert(plan(&s,2,1,1,&old)&&old==2);
  compose(&s,old,1,101,1);
  verify(&a,1,1);verify(&a,2,1);verify(&a,3,1);verify(&a,4,2);
  puts("OAI_RC_E1_CASE forward_mapping_and_e1_response");
  pdusession_t moved=s;
  assert(!plan(&s,4,1,1,&old)); /* last source flow */
  assert(memcmp(&s,&moved,sizeof(s))==0);
  puts("OAI_RC_E1_CASE empty_source_rejected");
  assert(plan(&s,2,2,1,&old)&&old==1);
  compose(&s,old,2,101,1);
  assert(memcmp(orig,a.qfi2drb_table,sizeof(orig))==0);
  assert(memcmp(&s,&old_s,sizeof(s))==0);
  puts("OAI_RC_E1_CASE reversal");
  assert(memcmp(other1,b.qfi2drb_table,sizeof(other1))==0);
  assert(memcmp(other2,c.qfi2drb_table,sizeof(other2))==0);
  puts("OAI_RC_E1_CASE other_ue_and_session_isolation");
  return 0;
}
'''
file=out/"e1_mapping_component.c"
file.write_text(fixture+"\n"+types+"\n"+"\n".join(functions)+"\n"+test+"\n"+cuup+"\n"+end)
subprocess.run(["cc","-std=gnu11","-O1","-g","-Wall","-Wextra","-fsanitize=address,undefined","-fno-omit-frame-pointer","-fno-pie","-no-pie",str(file),"-o",str(out/"e1_mapping_component")],check=True)
run=subprocess.check_output([str(out/"e1_mapping_component")],text=True)
print(run,flush=True)
expected=["rejects_without_mutation","forward_mapping_and_e1_response","empty_source_rejected","reversal","other_ue_and_session_isolation"]
require([line for line in run.splitlines() if line.startswith("OAI_RC_E1_CASE ") ]==["OAI_RC_E1_CASE "+x for x in expected],"missing cases")
receipt={"status":"OAI_RC_RRC_E1_SDAP_EXTRACTED_COMPOSITION_PASS","source_pin":PIN,"upstream_callback_print_only":True,
         "source_hashes":{str(p.relative_to(root)):hashlib.sha256(p.read_bytes()).hexdigest() for p in (ng,rc,up)},
         "extracted_functions":{n:hashlib.sha256(f.encode()).hexdigest() for n,f in zip(names,functions)},
         "cuup_block_sha256":hashlib.sha256(cuup.encode()).hexdigest(),"cases":expected,"fixture_four_flows":True,
         "full_abi":False,"live_rc":False,"rrc_task_transaction":False,"on_wire_e1":False,
         "empty_drb_removal_recreation":False,"production_decision":"NO_GO"}
(out/"receipt.json").write_text(json.dumps(receipt,indent=2)+"\n")
print(json.dumps(receipt),flush=True)
