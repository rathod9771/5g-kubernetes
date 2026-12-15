/* Real E1 request ABI + exact generated wrapper functions.
 * The common CU-UP dispatch body is stubbed: no actual SDAP or PDCP mutation. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "oran_oai_rc_direct_guard.h"
#include "cucp_cuup_handler.h"
#include "cuup_cucp_if.h"
static bool external_e1;
static unsigned calls,normal_calls,rc_calls;
static void normal(const e1ap_bearer_modif_resp_t *r) { assert(r);normal_calls++; }
static e1_if_t iface={.bearer_modif_response=normal};
e1_if_t *get_e1_if(void){return &iface;}
bool e1_used(void){return external_e1;}
static void e1_bearer_context_modif_impl(const e1ap_bearer_mod_req_t *req,e1_rc_direct_reply_t reply,void *opaque)
{
  calls++;
  e1ap_bearer_modif_resp_t r={.gNB_cu_cp_ue_id=req->gNB_cu_cp_ue_id,.gNB_cu_up_ue_id=req->gNB_cu_up_ue_id};
  reply(&r,opaque);
}
#include "rc-direct-wrappers.inc"
static void rc(const e1ap_bearer_modif_resp_t *r,void *opaque)
{
  assert(r && opaque && r->gNB_cu_cp_ue_id==1 && r->gNB_cu_up_ue_id==1);
  ++*(unsigned *)opaque;
  rc_calls++;
}
#define CHECK(name,expr) do { assert(expr); puts("OAI_RC_DIRECT_CASE " name); } while(0)
#define REJECT(name,change,undo) do { change; CHECK(name,!e1_bearer_context_modif_rc_direct(&r,rc,&a)&&calls==3&&a==1); undo; } while(0)
int main(void)
{
  pdu_session_to_mod_t *p=calloc(1,sizeof(*p));assert(p);
  e1ap_bearer_mod_req_t r={.gNB_cu_cp_ue_id=1,.gNB_cu_up_ue_id=1,.numPDUSessionsMod=1,.pduSessionMod=p};
  p->sessionId=1;p->numDRB2Modify=2;
  DRB_nGRAN_to_mod_t *d=p->DRBnGRanModList;
  d[0].id=2;d[1].id=3;d[0].numQosFlowsMod=1;d[1].numQosFlowsMod=2;
  d[0].qosFlows[0].qfi=3;d[1].qosFlows[0].qfi=2;d[1].qosFlows[1].qfi=4;
  for(int i=0;i<2;i++)for(int j=0;j<d[i].numQosFlowsMod;j++)
    d[i].qosFlows[j].qos_params.qos_characteristics.non_dynamic.fiveqi=1;
  unsigned a=0,b=0;
  CHECK("valid_mapping",oran_rc_direct_mapping_only(&r));
  CHECK("private_reply_a",e1_bearer_context_modif_rc_direct(&r,rc,&a)&&a==1&&normal_calls==0&&calls==1);
  CHECK("private_reply_b",e1_bearer_context_modif_rc_direct(&r,rc,&b)&&a==1&&b==1&&rc_calls==2&&calls==2);
  e1_bearer_context_modif(&r);
  CHECK("normal_route_preserved",normal_calls==1&&rc_calls==2&&calls==3);
  REJECT("external_e1",external_e1=true,external_e1=false);
  CHECK("null_callback",!e1_bearer_context_modif_rc_direct(&r,NULL,&a)&&calls==3);
  CHECK("null_owner",!e1_bearer_context_modif_rc_direct(&r,rc,NULL)&&calls==3);
  CHECK("null_request",!e1_bearer_context_modif_rc_direct(NULL,rc,&a)&&calls==3);
  security_information_t sec={0};
  REJECT("security_change",r.secInfo=&sec,r.secInfo=NULL);
  REJECT("data_discard",r.dataDiscardRequired=true,r.dataDiscardRequired=false);
  REJECT("session_setup",r.numPDUSessions=1,r.numPDUSessions=0);
  REJECT("session_remove",r.numPDUSessionsRem=1,r.numPDUSessionsRem=0);
  REJECT("missing_session",r.pduSessionMod=NULL,r.pduSessionMod=p);
  REJECT("invalid_session",p->sessionId=0,p->sessionId=1);
  REJECT("drb_setup",p->numDRB2Setup=1,p->numDRB2Setup=0);
  REJECT("drb_remove",p->n_drb_to_remove=1,p->n_drb_to_remove=0);
  REJECT("duplicate_drb",d[1].id=2,d[1].id=3);
  REJECT("pdcp_status",d[0].pdcp_sn_status_requested=true,d[0].pdcp_sn_status_requested=false);
  REJECT("tunnel_change",d[0].numDlUpParam=1,d[0].numDlUpParam=0);
  REJECT("empty_flow_list",d[0].numQosFlowsMod=0,d[0].numQosFlowsMod=1);
  REJECT("duplicate_qfi",d[1].qosFlows[0].qfi=3,d[1].qosFlows[0].qfi=2);
  REJECT("invalid_qfi",d[1].qosFlows[0].qfi=64,d[1].qosFlows[0].qfi=2);
  REJECT("non_gbr",d[1].qosFlows[0].qos_params.qos_characteristics.non_dynamic.fiveqi=9,d[1].qosFlows[0].qos_params.qos_characteristics.non_dynamic.fiveqi=1);
  CHECK("all_rejections_no_dispatch",calls==3&&normal_calls==1&&rc_calls==2);
  free(p);
  puts("OAI_RC_DIRECT_COMPONENT_PASS cases=24");
  return 0;
}
