/* Actual pinned OAI E1 message ABI; no E1 transport or RRC dispatch. */
#include <assert.h>
#include <stdlib.h>
#include <stdio.h>
#include "oran_oai_rc_e1_adapter.h"
static void fixture(oran_rc_snapshot *s){
 memset(s,0,sizeof(*s));s->cp=101;s->up=202;s->session=1;s->source=2;s->target=3;s->default_drb=1;s->moved=2;s->count=4;
 const int drb[]={1,2,2,3},fiveqi[]={9,1,2,3};
 for(int i=0;i<4;i++){s->flow[i].drb=drb[i];s->flow[i].qos.qfi=i+1;
 s->flow[i].qos.qos_params.qos_characteristics.non_dynamic.fiveqi=fiveqi[i];}
}
static void response(const oran_rc_e1_request *e,e1ap_bearer_modif_resp_t *r,pdu_session_modif_t *p){
 memset(p,0,sizeof(*p));memset(r,0,sizeof(*r));
 r->gNB_cu_cp_ue_id=e->req.gNB_cu_cp_ue_id;r->gNB_cu_up_ue_id=e->req.gNB_cu_up_ue_id;
 r->numPDUSessionsMod=1;r->pduSessionMod=p;p->id=e->pdu.sessionId;p->numDRBModified=2;
 for(int i=0;i<2;i++){const DRB_nGRAN_to_mod_t *a=&e->pdu.DRBnGRanModList[i];
 DRB_nGRAN_modified_t *b=&p->DRBnGRanModList[i];b->id=a->id;b->numQosFlowSetup=a->numQosFlowsMod;
 for(int j=0;j<a->numQosFlowsMod;j++)b->qosFlows[j].qfi=a->qosFlows[j].qfi;}
}
#define CASE(name,condition) do{assert(condition);puts("PASS " name);count++;}while(0)
int main(void){
 int count=0;oran_rc_snapshot s,old;fixture(&s);old=s;
 oran_rc_e1_request *e=calloc(1,sizeof(*e));pdu_session_modif_t *p=calloc(1,sizeof(*p));assert(e&&p);
 e1ap_bearer_modif_resp_t r;
 CASE("forward_build",oran_rc_build_e1(&s,false,e));
 CASE("snapshot_unchanged",memcmp(&old,&s,sizeof(s))==0);
 CASE("forward_mapping",e->pdu.DRBnGRanModList[0].id==3&&e->pdu.DRBnGRanModList[0].numQosFlowsMod==2&&e->pdu.DRBnGRanModList[0].qosFlows[0].qfi==2&&e->pdu.DRBnGRanModList[1].id==2&&e->pdu.DRBnGRanModList[1].numQosFlowsMod==1&&e->pdu.DRBnGRanModList[1].qosFlows[0].qfi==3);
 response(e,&r,p);CASE("complete_response",oran_rc_match_e1(e,&r)==ORAN_RC_E1_MATCH);
 r.gNB_cu_cp_ue_id++;CASE("wrong_cp",oran_rc_match_e1(e,&r)==ORAN_RC_E1_UNRELATED);
 response(e,&r,p);r.gNB_cu_up_ue_id++;CASE("wrong_up",oran_rc_match_e1(e,&r)==ORAN_RC_E1_UNRELATED);
 response(e,&r,p);p->id++;CASE("wrong_session",oran_rc_match_e1(e,&r)==ORAN_RC_E1_HOLD);
 response(e,&r,p);p->numDRBFailedToMod=1;CASE("partial_drb_failure",oran_rc_match_e1(e,&r)==ORAN_RC_E1_HOLD);
 response(e,&r,p);p->DRBnGRanModList[1].numQosFlowFailed=1;CASE("partial_qfi_failure",oran_rc_match_e1(e,&r)==ORAN_RC_E1_HOLD);
 response(e,&r,p);p->DRBnGRanModList[0].qosFlows[1].qfi=2;CASE("duplicate_qfi",oran_rc_match_e1(e,&r)==ORAN_RC_E1_HOLD);
 response(e,&r,p);p->DRBnGRanModList[0].numQosFlowSetup=1;CASE("incomplete_mapping",oran_rc_match_e1(e,&r)==ORAN_RC_E1_HOLD);
 response(e,&r,p);p->DRBnGRanModList[0].qosFlows[1].qfi=63;CASE("unexpected_qfi",oran_rc_match_e1(e,&r)==ORAN_RC_E1_HOLD);
 response(e,&r,p);p->DRBnGRanModList[1].id=3;CASE("duplicate_drb",oran_rc_match_e1(e,&r)==ORAN_RC_E1_HOLD);
 response(e,&r,p);p->DRBnGRanModList[0].numUpParam=1;CASE("unexpected_tunnel_change",oran_rc_match_e1(e,&r)==ORAN_RC_E1_HOLD);
 response(e,&r,p);p->numDRBSetup=1;CASE("unexpected_drb_setup",oran_rc_match_e1(e,&r)==ORAN_RC_E1_HOLD);
 CASE("reverse_build",oran_rc_build_e1(&s,true,e));
 CASE("reverse_mapping",e->pdu.DRBnGRanModList[0].id==2&&e->pdu.DRBnGRanModList[0].numQosFlowsMod==2&&e->pdu.DRBnGRanModList[1].id==3&&e->pdu.DRBnGRanModList[1].numQosFlowsMod==1);
 response(e,&r,p);CASE("reverse_response",oran_rc_match_e1(e,&r)==ORAN_RC_E1_MATCH);
 fixture(&s);s.target=1;CASE("protect_default",!oran_rc_build_e1(&s,false,e));
 fixture(&s);s.flow[2].drb=3;CASE("source_empty_or_target_full",!oran_rc_build_e1(&s,false,e));
 fixture(&s);s.flow[3].qos.qos_params.qos_characteristics.non_dynamic.fiveqi=4;CASE("dedicated_class",!oran_rc_build_e1(&s,false,e));
 fixture(&s);s.flow[3].qos.qos_params.qos_characteristics.non_dynamic.fiveqi=9;CASE("non_gbr_class",!oran_rc_build_e1(&s,false,e));
 fixture(&s);s.flow[3].qos.qos_params.qos_characteristics.qos_type=1;CASE("dynamic_class",!oran_rc_build_e1(&s,false,e));
 fixture(&s);s.flow[3].qos.qfi=2;CASE("ambiguous_qfi",!oran_rc_build_e1(&s,false,e));
 free(e);free(p);printf("OAI_RC_E1_ADAPTER_PASS cases=%d\n",count);return 0;
}
