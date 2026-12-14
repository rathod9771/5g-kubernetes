#!/usr/bin/env python3
"""Build-only experimental RC callback -> RRC ITTI read-only preview."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

PIN="31eb466a7d598a7f0a8850b0a7405dca16290b9a"
root,receipt=map(Path,sys.argv[1:])
assert subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()==PIN
paths={
 "types":"openair2/COMMON/rrc_messages_types.h",
 "defs":"openair2/COMMON/rrc_messages_def.h",
 "rc":"openair2/E2AP/RAN_FUNCTION/O-RAN/ran_func_rc.c",
 "rrc":"openair2/RRC/NR/rrc_gNB.c",
 "ngap":"openair3/NGAP/ngap_common.c",
}
def replace(s,old,new):
    if s.count(old)!=1:
        raise RuntimeError("Unexpected source anchor: "+old[:100])
    return s.replace(old,new,1)
original={k:(root/v).read_text() for k,v in paths.items()}
updated=dict(original)
# NGAP ASN.1 BIT STRING uses MSB alignment. The prior OCTET_STRING
# conversion retained six padding bits for Set ID and two for Pointer.
old_guami="""  OCTET_STRING_TO_INT16(&in->aMFSetID, out.amf_set_id);
  OCTET_STRING_TO_INT8(&in->aMFPointer, out.amf_pointer);"""
new_guami="""  DevAssert(in->aMFSetID.size == 2 && in->aMFSetID.bits_unused == 6);
  DevAssert(in->aMFPointer.size == 1 && in->aMFPointer.bits_unused == 2);
  OCTET_STRING_TO_INT16(&in->aMFSetID, out.amf_set_id);
  out.amf_set_id >>= in->aMFSetID.bits_unused;
  OCTET_STRING_TO_INT8(&in->aMFPointer, out.amf_pointer);
  out.amf_pointer >>= in->aMFPointer.bits_unused;"""
updated["ngap"]=replace(updated["ngap"],old_guami,new_guami)
# Compile the actual old/new decoder functions with the exact upstream
# conversion macros in a minimal host fixture; not a full ASN.1 ABI test.
def decoder(src):
    m=re.findall(r"(?m)^nr_guami_t decode_ngap_guami\([^;]*?\)\n\{[\s\S]*?^\}",src)
    if len(m)!=1: raise RuntimeError("GUAMI decoder drift")
    return m[0]
conv=(root/"openair3/UTILS/conversions.h").read_text().splitlines()
def macro(name):
    hits=[i for i,line in enumerate(conv) if line.startswith("#define "+name+"(")]
    if len(hits)!=1: raise RuntimeError("Conversion macro drift "+name)
    i=hits[0]; lines=[conv[i]]
    while lines[-1].rstrip().endswith("\\"):
        i+=1; lines.append(conv[i])
    return "\n".join(lines)
fixture=r'''
#include <assert.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#define DevAssert(x) assert(x)
#define DevCheck(x,...) assert(x)
typedef struct {uint8_t *buf; size_t size; int bits_unused;} BIT_STRING_t;
typedef struct {BIT_STRING_t pLMNIdentity,aMFRegionID,aMFSetID,aMFPointer;} NGAP_GUAMI_t;
typedef struct {struct {uint16_t mcc,mnc; uint8_t mnc_digit_length;} plmn;
 uint8_t amf_region_id,amf_pointer; uint16_t amf_set_id;} nr_guami_t;
'''
macros="\n".join(macro(n) for n in ("BUFFER_TO_INT8","BUFFER_TO_INT16","OCTET_STRING_TO_INT8","OCTET_STRING_TO_INT16","TBCD_TO_MCC_MNC"))
tests=r'''
int main(void) {
 uint8_t plmn[]={0x02,0xf8,0x39},region[]={2},set[]={0,0x40},ptr[]={0x04};
 NGAP_GUAMI_t in={.pLMNIdentity={plmn,3,0},.aMFRegionID={region,1,0},
   .aMFSetID={set,2,6},.aMFPointer={ptr,1,2}};
 nr_guami_t old=old_decode_ngap_guami(&in);
 assert(old.amf_set_id==64 && old.amf_pointer==4);
 for(unsigned s=0;s<1024;s++) for(unsigned p=0;p<64;p++){
   set[0]=(s<<6)>>8;set[1]=(s<<6)&255;ptr[0]=p<<2;
   nr_guami_t v=decode_ngap_guami(&in);
   assert(v.amf_set_id==s && v.amf_pointer==p && v.amf_region_id==2);
   assert(v.plmn.mcc==208 && v.plmn.mnc==93 && v.plmn.mnc_digit_length==2);
 }
 puts("OAI_GUAMI_DECODER_PASS all_65536_set_pointer_combinations old_padding_defect_reproduced");
}
'''
fixture_path=receipt.parent/"guami-decoder-fixture.c"
fixture_path.write_text(fixture+"\n"+macros+"\n"+decoder(original["ngap"]).replace("decode_ngap_guami(","old_decode_ngap_guami(",1)+"\n"+decoder(updated["ngap"])+"\n"+tests)
binary=receipt.parent/"guami-decoder-fixture"
subprocess.run(["cc","-std=c11","-Wall","-Wextra","-Werror","-fsanitize=undefined","-o",str(binary),str(fixture_path)],check=True)
subprocess.run([str(binary)],check=True)
types=r'''
/* Experimental preview only: copy scalars, never decoder-owned pointers. */
typedef struct {
  uint64_t ran_ue_id, amf_ue_ngap_id;
  uint16_t mcc, mnc, amf_set_id;
  uint8_t mnc_digits, amf_region_id, amf_pointer;
  uint8_t drb, qfi, direction;
} oai_rc_mapping_preview_req_t;
#define OAI_RC_MAPPING_PREVIEW_REQ(m) ((m)->ittiMsg.oai_rc_mapping_preview_req)

'''
anchor="#define RRC_STATE_IND(mSGpTR)"
updated["types"]=replace(updated["types"],anchor,types+anchor)
updated["defs"]+="\nMESSAGE_DEF(OAI_RC_MAPPING_PREVIEW_REQ, MESSAGE_PRIORITY_MED, oai_rc_mapping_preview_req_t, oai_rc_mapping_preview_req)\n"
updated["rc"]=replace(updated["rc"],'#include "common/ran_context.h"','#include "common/ran_context.h"\n#include "intertask_interface.h"\n#include <stdlib.h>')
# Keep experimental callback disabled unless explicitly activated; no live run here.
# The existing FlexRIC answer contract is retained, not certified as a success/failure outcome.
callback=r'''
sm_ag_if_ans_t write_ctrl_rc_sm(void const* data)
{
  sm_ag_if_ans_t ans = {.type = CTRL_OUTCOME_SM_AG_IF_ANS_V0};
  ans.ctrl_out.type = RAN_CTRL_V1_3_AGENT_IF_CTRL_ANS_V0;
  const char *enabled = getenv("OAI_RC_MAPPING_PREVIEW");
  if (!enabled || enabled[0] != '1' || enabled[1] != '\0')
    return ans;
  const rc_ctrl_req_data_t *ctrl = data;
  if (!ctrl || get_e2_node_type() != ngran_gNB_CU ||
      ctrl->hdr.format != FORMAT_1_E2SM_RC_CTRL_HDR ||
      ctrl->msg.format != FORMAT_1_E2SM_RC_CTRL_MSG ||
      ctrl->hdr.frmt_1.ric_style_type != 1 ||
      ctrl->hdr.frmt_1.ctrl_act_id != 2 ||
      ctrl->hdr.frmt_1.ue_id.type != GNB_UE_ID_E2SM ||
      ctrl->msg.frmt_1.sz_ran_param != 2 ||
      !ctrl->msg.frmt_1.ran_param)
    goto reject;
  const ue_id_e2sm_t *id = &ctrl->hdr.frmt_1.ue_id;
  if (!id->gnb.ran_ue_id || !*id->gnb.ran_ue_id ||
      *id->gnb.ran_ue_id > UINT32_MAX ||
      id->gnb.amf_ue_ngap_id >= (UINT64_C(1) << 40) ||
      id->gnb.gnb_cu_ue_f1ap_lst_len != 1 ||
      !id->gnb.gnb_cu_ue_f1ap_lst ||
      id->gnb.gnb_cu_ue_f1ap_lst[0] != *id->gnb.ran_ue_id)
    goto reject;
  const seq_ran_param_t *p = ctrl->msg.frmt_1.ran_param;
  if (p[0].ran_param_id != 1 ||
      p[0].ran_param_val.type != ELEMENT_KEY_FLAG_TRUE_RAN_PARAMETER_VAL_TYPE ||
      !p[0].ran_param_val.flag_true ||
      p[0].ran_param_val.flag_true->type != INTEGER_RAN_PARAMETER_VALUE ||
      p[1].ran_param_id != 2 ||
      p[1].ran_param_val.type != LIST_RAN_PARAMETER_VAL_TYPE ||
      !p[1].ran_param_val.lst ||
      p[1].ran_param_val.lst->sz_lst_ran_param != 1 ||
      !p[1].ran_param_val.lst->lst_ran_param)
    goto reject;
  const lst_ran_param_t *l = p[1].ran_param_val.lst->lst_ran_param;
  if (l->ran_param_struct.sz_ran_param_struct != 2 || !l->ran_param_struct.ran_param_struct)
    goto reject;
  const seq_ran_param_t *q = l->ran_param_struct.ran_param_struct;
  if (q[0].ran_param_id != 4 ||
      q[0].ran_param_val.type != ELEMENT_KEY_FLAG_TRUE_RAN_PARAMETER_VAL_TYPE ||
      !q[0].ran_param_val.flag_true ||
      q[0].ran_param_val.flag_true->type != INTEGER_RAN_PARAMETER_VALUE ||
      q[1].ran_param_id != 5 ||
      q[1].ran_param_val.type != ELEMENT_KEY_FLAG_FALSE_RAN_PARAMETER_VAL_TYPE ||
      !q[1].ran_param_val.flag_false ||
      q[1].ran_param_val.flag_false->type != INTEGER_RAN_PARAMETER_VALUE)
    goto reject;
  int64_t drb = p[0].ran_param_val.flag_true->int_ran;
  int64_t qfi = q[0].ran_param_val.flag_true->int_ran;
  int64_t direction = q[1].ran_param_val.flag_false->int_ran;
  if (drb < 1 || drb > 32 || qfi < 1 || qfi > 63 || (direction != 0 && direction != 1))
    goto reject;
  MessageDef *msg = itti_alloc_new_message(TASK_UNKNOWN, 0, OAI_RC_MAPPING_PREVIEW_REQ);
  if (!msg)
    goto reject;
  OAI_RC_MAPPING_PREVIEW_REQ(msg) = (oai_rc_mapping_preview_req_t){
    .ran_ue_id=*id->gnb.ran_ue_id, .amf_ue_ngap_id=id->gnb.amf_ue_ngap_id,
    .mcc=id->gnb.guami.plmn_id.mcc, .mnc=id->gnb.guami.plmn_id.mnc,
    .mnc_digits=id->gnb.guami.plmn_id.mnc_digit_len,
    .amf_region_id=id->gnb.guami.amf_region_id,
    .amf_set_id=id->gnb.guami.amf_set_id, .amf_pointer=id->gnb.guami.amf_ptr,
    .drb=drb, .qfi=qfi, .direction=direction
  };
  itti_send_msg_to_task(TASK_RRC_GNB, 0, msg);
  printf("OAI_RC_PREVIEW_ENQUEUED ue=%lu qfi=%ld drb=%ld; no mapping applied\n",
         (unsigned long)*id->gnb.ran_ue_id, (long)qfi, (long)drb);
  return ans;
reject:
  printf("OAI_RC_PREVIEW_REJECT callback input\n");
  return ans;
}
'''
pattern=r"(?m)^sm_ag_if_ans_t write_ctrl_rc_sm\(void const\* data\)\n\{[\s\S]*?^\}"
matches=re.findall(pattern,updated["rc"])
if len(matches)!=1 or "qfi = %ld" not in matches[0]:
    raise RuntimeError("Unexpected RC callback")
updated["rc"]=replace(updated["rc"],matches[0],callback.strip())
handler=r'''
/* Runs on the RRC task. No writes to UE state, no E1 send, no NGAP response.
 * A candidate is only a structural preview, not an accepted RC transaction. */
static void oai_rc_mapping_preview(gNB_RRC_INST *rrc, const oai_rc_mapping_preview_req_t *req)
{
  const char *reason = "unknown_ue";
  rrc_gNB_ue_context_t *ctx = rrc_gNB_get_ue_context(rrc, req->ran_ue_id);
  if (!ctx)
    goto reject;
  gNB_RRC_UE_t *ue = &ctx->ue_context;
  reason = "identity_mismatch";
  if (ue->rrc_ue_id != req->ran_ue_id ||
      ue->amf_ue_ngap_id != req->amf_ue_ngap_id ||
      ue->ue_guami.plmn.mcc != req->mcc ||
      ue->ue_guami.plmn.mnc != req->mnc ||
      ue->ue_guami.plmn.mnc_digit_length != req->mnc_digits ||
      ue->ue_guami.amf_region_id != req->amf_region_id ||
      ue->ue_guami.amf_set_id != req->amf_set_id ||
      ue->ue_guami.amf_pointer != req->amf_pointer) {
    LOG_I(NR_RRC, "OAI_RC_IDENTITY_DIAG stored ran=%u amf=%lu plmn=%u/%u/%u guami=%u/%u/%u requested ran=%lu amf=%lu plmn=%u/%u/%u guami=%u/%u/%u\n",
          ue->rrc_ue_id, (unsigned long)ue->amf_ue_ngap_id,
          (unsigned)ue->ue_guami.plmn.mcc, (unsigned)ue->ue_guami.plmn.mnc, (unsigned)ue->ue_guami.plmn.mnc_digit_length,
          (unsigned)ue->ue_guami.amf_region_id, (unsigned)ue->ue_guami.amf_set_id, (unsigned)ue->ue_guami.amf_pointer,
          (unsigned long)req->ran_ue_id, (unsigned long)req->amf_ue_ngap_id,
          (unsigned)req->mcc, (unsigned)req->mnc, (unsigned)req->mnc_digits,
          (unsigned)req->amf_region_id, (unsigned)req->amf_set_id, (unsigned)req->amf_pointer);
    goto reject;
  }
  reason = "busy_or_unready";
  if (!ue->f1_ue_context_active || ue->ongoing_reconfiguration ||
      ue->delayed_action.ongoing_transaction || ue->ho_context)
    goto reject;
  for (int i=0; i<NR_RRC_TRANSACTION_IDENTIFIER_NUMBER; i++)
    if (ue->xids[i] != RRC_ACTION_NONE)
      goto reject;
  reason = "unknown_target_drb";
  drb_t *target = get_drb(&ue->drbs, req->drb);
  if (!target)
    goto reject;
  reason = "session_not_established";
  rrc_pdu_session_param_t *session = find_pduSession(&ue->pduSessions, target->pdusession_id);
  if (!session || session->status != PDU_SESSION_STATUS_ESTABLISHED)
    goto reject;
  reason = "unknown_qfi_or_noop";
  nr_rrc_qos_t *flow = find_qos(&session->param.qos, req->qfi);
  if (!flow || flow->drb_id == target->drb_id)
    goto reject;
  reason = "invalid_source_or_default_drb";
  drb_t *source = get_drb(&ue->drbs, flow->drb_id);
  if (!source || source->pdusession_id != target->pdusession_id ||
      source->drb_id == session->param.sdap_config.default_drb ||
      target->drb_id == session->param.sdap_config.default_drb)
    goto reject;
  int src_count=0, dst_count=0;
  FOR_EACH_SEQ_ARR(nr_rrc_qos_t *, q, &session->param.qos) {
    src_count += q->drb_id == source->drb_id;
    dst_count += q->drb_id == target->drb_id;
  }
  reason = "source_would_empty_or_target_unoccupied_or_full";
  if (src_count < 2 || dst_count < 1 || dst_count >= 5)
    goto reject;
  LOG_I(NR_RRC, "OAI_RC_PREVIEW_CANDIDATE ue=%u session=%d qfi=%u source=%d target=%d direction=%u mutation=0\n",
        ue->rrc_ue_id, session->param.pdusession_id, (unsigned)req->qfi,
        source->drb_id, target->drb_id, (unsigned)req->direction);
  return;
reject:
  LOG_I(NR_RRC, "OAI_RC_PREVIEW_REJECT RRC reason=%s mutation=0\n", reason);
}

'''
anchor="mui_t rrc_gNB_mui = 0;"
updated["rrc"]=replace(updated["rrc"],anchor,anchor+"\n"+handler)
anchor="      case NGAP_PDUSESSION_MODIFY_REQ:\n"
updated["rrc"]=replace(updated["rrc"],anchor,
    "      case OAI_RC_MAPPING_PREVIEW_REQ:\n"
    "        oai_rc_mapping_preview(RC.nrrrc[instance], &OAI_RC_MAPPING_PREVIEW_REQ(msg_p));\n"
    "        break;\n\n"+anchor)
for k,path in paths.items():
    (root/path).write_text(updated[k])
expected=set(paths.values())|{"openair2/RRC/NR/rrc_gNB_NGAP.c"}
actual=set(subprocess.check_output(["git","-C",str(root),"diff","--name-only"],text=True).splitlines())
if actual!=expected:
    raise RuntimeError("Unexpected patched source set: "+str(actual))
result={"status":"OAI_RC_RRC_PREVIEW_SOURCE_PREPARED","pin":PIN,
        "source_hashes":{paths[k]:hashlib.sha256(original[k].encode()).hexdigest() for k in paths},
        "patched_hashes":{paths[k]:hashlib.sha256(updated[k].encode()).hexdigest() for k in paths},
        "guami_decoder_component_cases":65536,"old_padding_defect_reproduced":True,
        "full_gnb_build":False,"read_only":True,"enabled_by_default":False,"itti_scalar_copy":True,
        "actual_callback_execution":False,"actual_rrc_task_execution":False,"live_rc":False,
        "e1_dispatch":False,"rrc_reconfiguration":False,"control_outcome_qualified":False,
        "resource_class_eligibility_qualified":False,"production_decision":"NO_GO"}
receipt.write_text(json.dumps(result,indent=2)+"\n")
print(json.dumps(result),flush=True)
