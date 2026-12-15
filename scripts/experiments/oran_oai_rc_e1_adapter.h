/* Experimental RC E1 mapping-only adapter; not connected to live RRC. */
#ifndef ORAN_OAI_RC_E1_ADAPTER_H
#define ORAN_OAI_RC_E1_ADAPTER_H
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include "e1ap_messages_types.h"

typedef struct {
 uint32_t cp,up;
 long session,source,target,default_drb;
 uint8_t moved;
 int count;
 struct {long drb; qos_flow_to_setup_t qos;} flow[64];
} oran_rc_snapshot;

typedef struct {
 e1ap_bearer_mod_req_t req;
 pdu_session_to_mod_t pdu;
} oran_rc_e1_request;

typedef enum {ORAN_RC_E1_UNRELATED,ORAN_RC_E1_HOLD,ORAN_RC_E1_MATCH} oran_rc_e1_result;

/* Deliberately narrow first live experiment: standardized GBR 5QI 1/2/3,
 * two occupied non-default DRBs, max two GBR flows per DRB. The caller
 * must establish UE identity, direction semantics and exclusive ownership.
 * No mutation of the snapshot or actual OAI UE state. */
static inline bool oran_rc_build_e1(const oran_rc_snapshot *s,bool reverse,oran_rc_e1_request *out)
{
 if(!s||!out||s->count<4||s->count>64||s->session<1||s->session>255||
    s->source<1||s->source>32||s->target<1||s->target>32||
    s->default_drb<1||s->default_drb>32||s->source==s->target||
    s->source==s->default_drb||s->target==s->default_drb||
    s->moved<1||s->moved>63) return false;
 bool seen[64]={0};int src=0,dst=0,def=0;bool moved=false;
 for(int i=0;i<s->count;i++){
   const long drb=s->flow[i].drb;
   const qos_flow_to_setup_t *q=&s->flow[i].qos;
   if(q->qfi<1||q->qfi>63||seen[q->qfi]||drb<1||drb>32) return false;
   seen[q->qfi]=true;
   if(drb==s->default_drb)def++;
   if(drb==s->source||drb==s->target){
     /* Actual OAI fill_e1_qos_flow_to_setup uses 0=NON_DYNAMIC. */
     if(q->qos_params.qos_characteristics.qos_type!=0||
        q->qos_params.qos_characteristics.non_dynamic.fiveqi<1||
        q->qos_params.qos_characteristics.non_dynamic.fiveqi>3) return false;
     if(drb==s->source)src++;else dst++;
   }
   if(q->qfi==s->moved){if(drb!=s->source)return false;moved=true;}
 }
 if(!moved||def!=1||src!=2||dst!=1)return false;
 memset(out,0,sizeof(*out));
 out->req.gNB_cu_cp_ue_id=s->cp;out->req.gNB_cu_up_ue_id=s->up;
 out->req.numPDUSessionsMod=1;out->req.pduSessionMod=&out->pdu;
 out->pdu.sessionId=s->session;out->pdu.numDRB2Modify=2;
 /* Apply the destination override first in each direction. The pinned
  * CU-UP loops in list order and SDAP removes only currently mapped QFIs.
  * This avoids a transient unmapped moved QFI, not a concurrency guarantee. */
 out->pdu.DRBnGRanModList[0].id=reverse?s->source:s->target;
 out->pdu.DRBnGRanModList[1].id=reverse?s->target:s->source;
 for(int i=0;i<s->count;i++){
   long drb=s->flow[i].drb;
   if(!reverse&&s->flow[i].qos.qfi==s->moved)drb=s->target;
   if(drb!=s->source&&drb!=s->target)continue;
   DRB_nGRAN_to_mod_t *d=&out->pdu.DRBnGRanModList[drb==out->pdu.DRBnGRanModList[0].id?0:1];
   d->qosFlows[d->numQosFlowsMod++]=s->flow[i].qos;
 }
 return true;
}
/* Match complete mapping evidence, not ACK alone. The caller must prove
 * exclusive ownership and matching E1 association; IDs alone do not
 * distinguish concurrent or late bearer modification responses. */
static inline oran_rc_e1_result oran_rc_match_e1(const oran_rc_e1_request *expected,const e1ap_bearer_modif_resp_t *r)
{
 if(!expected||!r)return ORAN_RC_E1_HOLD;
 if(r->gNB_cu_cp_ue_id!=expected->req.gNB_cu_cp_ue_id||r->gNB_cu_up_ue_id!=expected->req.gNB_cu_up_ue_id)
   return ORAN_RC_E1_UNRELATED;
 if(r->numPDUSessionsMod!=1||!r->pduSessionMod)return ORAN_RC_E1_HOLD;
 const pdu_session_modif_t *p=r->pduSessionMod;
 if(p->id!=expected->pdu.sessionId||p->numDRBModified!=2||p->numDRBFailedToMod||
    p->numDRBSetup||p->numDRBFailed||p->ng_DL_UP_TL_info||
    p->integrityProtectionIndication||p->confidentialityProtectionIndication)return ORAN_RC_E1_HOLD;
 bool drbs[2]={0};
 for(int i=0;i<2;i++){
   const DRB_nGRAN_modified_t *d=&p->DRBnGRanModList[i];
   int j=d->id==expected->pdu.DRBnGRanModList[0].id?0:d->id==expected->pdu.DRBnGRanModList[1].id?1:-1;
   if(j<0||drbs[j]||d->numQosFlowFailed||d->numUpParam||d->pdcp_status)return ORAN_RC_E1_HOLD;
   drbs[j]=true;
   const DRB_nGRAN_to_mod_t *e=&expected->pdu.DRBnGRanModList[j];
   if(d->numQosFlowSetup!=e->numQosFlowsMod||d->numQosFlowSetup<1||d->numQosFlowSetup>2)return ORAN_RC_E1_HOLD;
   bool seen[64]={0};
   for(int q=0;q<d->numQosFlowSetup;q++){
     int id=d->qosFlows[q].qfi;
     if(id<1||id>63||seen[id])return ORAN_RC_E1_HOLD;
     seen[id]=true;
   }
   for(int q=0;q<e->numQosFlowsMod;q++)if(!seen[e->qosFlows[q].qfi])return ORAN_RC_E1_HOLD;
 }
 return ORAN_RC_E1_MATCH;
}
#endif
