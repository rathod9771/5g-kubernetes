#!/usr/bin/env python3
"""Read-only actual RRC task/CU-UP generation and mapping agreement probe."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
root,receipt=map(Path,sys.argv[1:])
pin="31eb466a7d598a7f0a8850b0a7405dca16290b9a"
if subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()!=pin:
    raise RuntimeError("wrong source pin")
p=root/"openair2/RRC/NR/rrc_gNB.c"
s=p.read_text()
def one(s,a,b):
    if s.count(a)!=1:raise RuntimeError("anchor drift "+a[:100])
    return s.replace(a,b,1)
guard=r'''
#include "openair2/SDAP/nr_sdap/nr_sdap_entity.h"
/* Only accessed on TASK_RRC_GNB; no real bearer mutation. */
/* Synchronous shadow reservation, task-local only. Never persists across
 * ITTI dispatch during the synchronous exercise. The separate async
 * experiment deliberately holds the same shadow across dispatches. */
typedef struct {
  uint64_t ran, amf, generation, token;
  long session;
  bool active;
} oran_rc_shadow_owner;
static oran_rc_shadow_owner oran_rc_shadow;
static uint64_t oran_rc_shadow_serial;
static bool oran_rc_shadow_acquire(uint64_t ran, uint64_t amf, long session, uint64_t generation, uint64_t *token)
{
  if (!token || !ran || session < 1 || session > 255 || !generation ||
      oran_rc_shadow.active || oran_rc_shadow_serial == UINT64_MAX)
    return false;
  *token = ++oran_rc_shadow_serial;
  oran_rc_shadow = (oran_rc_shadow_owner){ran, amf, generation, *token, session, true};
  return true;
}
static bool oran_rc_shadow_release(uint64_t ran, uint64_t amf, long session, uint64_t generation, uint64_t token)
{
  if (!oran_rc_shadow.active || !token || oran_rc_shadow.ran != ran ||
      oran_rc_shadow.amf != amf || oran_rc_shadow.session != session ||
      oran_rc_shadow.generation != generation || oran_rc_shadow.token != token)
    return false;
  oran_rc_shadow = (oran_rc_shadow_owner){0};
  return true;
}
static bool oran_rc_shadow_exercise(uint64_t ran, uint64_t amf, long session, uint64_t generation)
{
  uint64_t token=0, other=0;
  if (!oran_rc_shadow_acquire(ran,amf,session,generation,&token))
    return false;
  long other_session=session==255 ? 1 : session+1;
  bool conflict=!oran_rc_shadow_acquire(ran,amf,other_session,generation,&other);
  bool stale=!oran_rc_shadow_release(ran,amf,session,generation,token-1);
  bool wrong_session=!oran_rc_shadow_release(ran,amf,other_session,generation,token);
  bool intact=oran_rc_shadow.active && oran_rc_shadow.token==token;
  bool released=oran_rc_shadow_release(ran,amf,session,generation,token);
  bool duplicate=!oran_rc_shadow_release(ran,amf,session,generation,token);
  return conflict && stale && wrong_session && intact && released && duplicate && !oran_rc_shadow.active;
}

/* One isolated-CU shadow reservation across actual RRC ITTI dispatches.
 * Only scalar message identity and a value-copy table survive dispatch.
 * This is not a lock on ordinary NGAP/F1/E1 procedures. */
static qfi2drb_t oran_rc_async_map[SDAP_MAX_QFI];
static int oran_rc_async_default;
static unsigned oran_rc_async_phase;
static bool oran_rc_async_matches(const oai_rc_shadow_continue_t *req, uint64_t token)
{
  return oran_rc_shadow.active && oran_rc_shadow.ran==req->ran &&
    oran_rc_shadow.amf==req->amf && oran_rc_shadow.session==req->session &&
    oran_rc_shadow.generation==req->generation && req->token==token;
}
static bool oran_rc_async_send(unsigned stage, uint64_t token)
{
  MessageDef *m=itti_alloc_new_message(TASK_RRC_GNB,0,OAI_RC_SHADOW_CONTINUE);
  if(!m)return false;
  OAI_RC_SHADOW_CONTINUE(m)=(oai_rc_shadow_continue_t){
    .ran=oran_rc_shadow.ran,.amf=oran_rc_shadow.amf,
    .session=oran_rc_shadow.session,.generation=oran_rc_shadow.generation,
    .token=token,.stage=stage};
  itti_send_msg_to_task(TASK_RRC_GNB,0,m);
  return true;
}
static bool oran_rc_async_start(gNB_RRC_UE_t *ue, long session, uint64_t generation,
                               const qfi2drb_t *map, int default_drb)
{
  uint64_t token=0;
  if(oran_rc_async_phase || !oran_rc_shadow_acquire(ue->rrc_ue_id,ue->amf_ue_ngap_id,session,generation,&token))
    return false;
  memcpy(oran_rc_async_map,map,sizeof(oran_rc_async_map));
  oran_rc_async_default=default_drb;
  oran_rc_async_phase=1;
  if(!oran_rc_async_send(1,token-1)){
    oran_rc_shadow_release(ue->rrc_ue_id,ue->amf_ue_ngap_id,session,generation,token);
    oran_rc_async_phase=0;
    return false;
  }
  LOG_I(NR_RRC,"OAI_RC_ASYNC_BEGIN ue=%u session=%ld generation=%lu token=%lu mutation=0\n",
        ue->rrc_ue_id,session,(unsigned long)generation,(unsigned long)token);
  return true;
}
static bool oran_rc_async_readback(gNB_RRC_INST *rrc, const oai_rc_shadow_continue_t *req)
{
  rrc_gNB_ue_context_t *ctx=rrc_gNB_get_ue_context(rrc,req->ran);
  if(!ctx)return false;
  gNB_RRC_UE_t *ue=&ctx->ue_context;
  if(ue->rrc_ue_id!=req->ran || ue->amf_ue_ngap_id!=req->amf ||
     !ue->f1_ue_context_active || ue->ongoing_reconfiguration ||
     ue->delayed_action.ongoing_transaction || ue->ho_context)return false;
  for(int i=0;i<NR_RRC_TRANSACTION_IDENTIFIER_NUMBER;i++)
    if(ue->xids[i]!=RRC_ACTION_NONE)return false;
  rrc_pdu_session_param_t *session=find_pduSession(&ue->pduSessions,req->session);
  if(!session || session->status!=PDU_SESSION_STATUS_ESTABLISHED ||
     session->param.sdap_config.default_drb!=oran_rc_async_default)return false;
  int expected[SDAP_MAX_QFI]={0};
  FOR_EACH_SEQ_ARR(nr_rrc_qos_t *,q,&session->param.qos){
    int id=oran_rc_snapshot_fill_e1_qos(&q->qos).qfi;
    drb_t *d=get_drb(&ue->drbs,q->drb_id);
    if(id<1 || id>=SDAP_MAX_QFI || expected[id] || !d || d->pdusession_id!=req->session)
      return false;
    expected[id]=q->drb_id;
  }
  qfi2drb_t now[SDAP_MAX_QFI];
  int def=0;
  uint64_t gen=0;
  if(!nr_sdap_rc_copy_gnb_map_by_id(req->ran,req->session,now,&def,&gen) ||
     gen!=req->generation || def!=oran_rc_async_default ||
     memcmp(now,oran_rc_async_map,sizeof(now))!=0)return false;
  for(int i=0;i<SDAP_MAX_QFI;i++)
    if(now[i].drb_id!=expected[i] ||
       now[i].entity_role!=(expected[i]?(SDAP_UL_RX|SDAP_DL_TX):0))return false;
  return true;
}
static void oran_rc_async_continue(gNB_RRC_INST *rrc, const oai_rc_shadow_continue_t *req)
{
  uint64_t token=oran_rc_shadow.token;
  if(oran_rc_async_phase==1 && req->stage==1 && token &&
     oran_rc_async_matches(req,token-1)){
    uint64_t other=0;
    long other_session=req->session==255?1:req->session+1;
    bool stale=!oran_rc_shadow_release(req->ran,req->amf,req->session,req->generation,req->token);
    bool conflict=!oran_rc_shadow_acquire(req->ran,req->amf,other_session,req->generation,&other);
    bool wrong_session=!oran_rc_shadow_release(req->ran,req->amf,other_session,req->generation,token);
    if(stale && conflict && wrong_session && oran_rc_shadow.active && oran_rc_shadow.token==token){
      oran_rc_async_phase=2;
      if(oran_rc_async_send(2,token)){
        LOG_I(NR_RRC,"OAI_RC_ASYNC_STALE ue=%lu session=%ld generation=%lu token=%lu conflict=1 stale=1 mutation=0\n",
              (unsigned long)req->ran,(long)req->session,(unsigned long)req->generation,(unsigned long)token);
        return;
      }
    }
    oran_rc_shadow_release(req->ran,req->amf,req->session,req->generation,token);
    oran_rc_async_phase=0;
    LOG_E(NR_RRC,"OAI_RC_ASYNC_ABORT stale_dispatch_or_enqueue\n");
    return;
  }
  if(oran_rc_async_phase==2 && req->stage==2 && token && oran_rc_async_matches(req,token)){
    bool stable=oran_rc_async_readback(rrc,req);
    bool released=oran_rc_shadow_release(req->ran,req->amf,req->session,req->generation,token);
    bool duplicate=!oran_rc_shadow_release(req->ran,req->amf,req->session,req->generation,token);
    oran_rc_async_phase=0;
    if(stable && released && duplicate && !oran_rc_shadow.active){
      LOG_I(NR_RRC,"OAI_RC_ASYNC_PASS ue=%lu session=%ld generation=%lu token=%lu stable=1 released=1 mutation=0\n",
            (unsigned long)req->ran,(long)req->session,(unsigned long)req->generation,(unsigned long)token);
      return;
    }
    LOG_E(NR_RRC,"OAI_RC_ASYNC_ABORT readback_or_release\n");
    return;
  }
  /* Unexpected messages never release another reservation. */
  LOG_E(NR_RRC,"OAI_RC_ASYNC_ABORT unexpected_dispatch\n");
}

static bool oran_rc_owner_probe_active;
static bool oran_rc_owner_probe(gNB_RRC_UE_t *ue, const oran_rc_snapshot *snap)
{
  if (oran_rc_owner_probe_active || !ue || !snap)
    return false;
  if (!ue->f1_ue_context_active || ue->ongoing_reconfiguration ||
      ue->delayed_action.ongoing_transaction || ue->ho_context)
    return false;
  for(int i=0;i<NR_RRC_TRANSACTION_IDENTIFIER_NUMBER;i++)
    if(ue->xids[i]!=RRC_ACTION_NONE)return false;
  oran_rc_owner_probe_active=true;
  qfi2drb_t first[SDAP_MAX_QFI],second[SDAP_MAX_QFI];
  int def1=0,def2=0;
  uint64_t gen1=0,gen2=0;
  bool ok=nr_sdap_rc_copy_gnb_map_by_id(snap->up,snap->session,first,&def1,&gen1);
  if(ok)ok=gen1!=0 && def1==snap->default_drb;
  if(ok){
    int expected[SDAP_MAX_QFI]={0};
    for(int i=0;i<snap->count;i++){
      int q=snap->flow[i].qos.qfi;
      if(q<1||q>=SDAP_MAX_QFI||expected[q]){
        ok=false;break;
      }
      expected[q]=snap->flow[i].drb;
    }
    for(int q=0;q<SDAP_MAX_QFI && ok;q++)
      ok=first[q].drb_id==expected[q] &&
         first[q].entity_role==(expected[q]?(SDAP_UL_RX|SDAP_DL_TX):0);
  }
  if(ok)ok=nr_sdap_rc_copy_gnb_map_by_id(snap->up,snap->session,second,&def2,&gen2);
  if(ok)ok=gen1==gen2 && def1==def2 &&
      memcmp(first,second,sizeof(first))==0;
  if(ok) {
    ok=oran_rc_shadow_exercise(ue->rrc_ue_id,ue->amf_ue_ngap_id,snap->session,gen1);
    if(ok)
      LOG_I(NR_RRC,"OAI_RC_SHADOW_RESERVATION_PASS ue=%u session=%ld generation=%lu conflict=1 stale=1 release=1 mutation=0\n",
            ue->rrc_ue_id,snap->session,(unsigned long)gen1);
  }
  if(ok)ok=oran_rc_async_start(ue,snap->session,gen1,first,def1);
  if(ok)
    LOG_I(NR_RRC,"OAI_RC_OWNER_READONLY_PROBE ue=%u session=%ld generation=%lu count=%d stable=1 mutation=0\n",
          ue->rrc_ue_id,snap->session,(unsigned long)gen1,snap->count);
  oran_rc_owner_probe_active=false;
  return ok;
}
'''
s=one(s,"static bool oran_rc_snapshot_preview(",guard+"\nstatic bool oran_rc_snapshot_preview(")
s=one(s,"  if (snap.count!=4)\n    return false;","  if (snap.count!=4 || !oran_rc_owner_probe(ue,&snap))\n    return false;")

types=root/"openair2/COMMON/rrc_messages_types.h"
defs=root/"openair2/COMMON/rrc_messages_def.h"
type_anchor="#define OAI_RC_MAPPING_PREVIEW_REQ(m)"
async_type='''/* Private RRC task-to-self shadow continuation: value-only payload. */
typedef struct {
  uint64_t ran, amf, generation, token;
  long session;
  unsigned stage;
} oai_rc_shadow_continue_t;
#define OAI_RC_SHADOW_CONTINUE(m) ((m)->ittiMsg.oai_rc_shadow_continue)
'''
types_src=one(types.read_text(),type_anchor,async_type+type_anchor)
defs_src=defs.read_text()
if "OAI_RC_SHADOW_CONTINUE" in defs_src:
    raise RuntimeError("duplicate shadow continuation message")
defs_src+="\nMESSAGE_DEF(OAI_RC_SHADOW_CONTINUE, MESSAGE_PRIORITY_MED, oai_rc_shadow_continue_t, oai_rc_shadow_continue)\n"
dispatch="      case OAI_RC_MAPPING_PREVIEW_REQ:\n"
s=one(s,dispatch,
    "      case OAI_RC_SHADOW_CONTINUE:\n"
    "        if (ITTI_MSG_ORIGIN_ID(msg_p) == TASK_RRC_GNB)\n"
    "          oran_rc_async_continue(RC.nrrrc[instance], &OAI_RC_SHADOW_CONTINUE(msg_p));\n"
    "        else\n"
    "          LOG_E(NR_RRC, \"OAI_RC_ASYNC_ABORT unexpected_origin\\n\");\n"
    "        break;\n\n"+dispatch)
types.write_text(types_src)
defs.write_text(defs_src)

p.write_text(s)
data=json.loads(receipt.read_text())
data.update(sdap_lifetime_overlay=True,rrc_owner_probe_source=True,shadow_reservation_source=True,async_shadow_source=True,async_shadow_runtime_qualified=False,rrc_owner_probe_sha256=hashlib.sha256(s.encode()).hexdigest(),async_itti_types_sha256=hashlib.sha256(types_src.encode()).hexdigest(),async_itti_defs_sha256=hashlib.sha256(defs_src.encode()).hexdigest(),live_rc=False,exclusive_ownership_qualified=False)
receipt.write_text(json.dumps(data,indent=2)+"\n")
print(json.dumps(data),flush=True)
