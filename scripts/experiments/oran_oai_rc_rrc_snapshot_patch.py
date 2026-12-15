#!/usr/bin/env python3
"""Read-only RRC-task actual session snapshot -> actual E1 request ABI."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
PIN="31eb466a7d598a7f0a8850b0a7405dca16290b9a"
root,receipt=map(Path,sys.argv[1:])
here=Path(__file__).resolve().parent
if subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()!=PIN:
    raise RuntimeError("wrong OAI source pin")
p=root/"openair2/RRC/NR/rrc_gNB.c"
s=p.read_text()
ng=(root/"openair2/RRC/NR/rrc_gNB_NGAP.c").read_text()
conv=re.findall(r"(?m)^static qos_flow_to_setup_t fill_e1_qos_flow_to_setup\([^;]*?\)\n\{[\s\S]*?^\}",ng)
if len(conv)!=1: raise RuntimeError("QoS converter drift")
converter=conv[0].replace("fill_e1_qos_flow_to_setup(","oran_rc_snapshot_fill_e1_qos(",1)
adapter=(here/"oran_oai_rc_e1_adapter.h").read_text()
guard=(here/"oran_oai_rc_direct_guard.h").read_text()
def one(text,old,new):
    if text.count(old)!=1: raise RuntimeError("anchor drift: "+old[:100])
    return text.replace(old,new,1)
handler=r'''
/* Read-only preflight inside the real RRC task after identity/busy checks.
 * No CU-UP state access, no dispatch, no RRC mutation. Both requests are
 * heap-backed; pointers into request objects must not escape this function. */
static bool oran_rc_snapshot_preview(gNB_RRC_UE_t *ue,
                                     rrc_pdu_session_param_t *session,
                                     int source, int target, uint8_t moved,
                                     unsigned direction)
{
  f1_ue_data_t ids=cu_get_f1_ue_data(ue->rrc_ue_id);
  if (ids.e1_assoc_id != -1 || direction != 0)
    return false;
  oran_rc_snapshot snap={.cp=ue->rrc_ue_id,.up=ue->rrc_ue_id,
    .session=session->param.pdusession_id,.source=source,.target=target,
    .default_drb=session->param.sdap_config.default_drb,.moved=moved};
  FOR_EACH_SEQ_ARR(nr_rrc_qos_t *, q, &session->param.qos) {
    if (snap.count >= 64 || q->qos.fiveQI_type != NON_DYNAMIC)
      return false;
    drb_t *drb=get_drb(&ue->drbs,q->drb_id);
    if (!drb || drb->pdusession_id != session->param.pdusession_id)
      return false;
    snap.flow[snap.count].drb=q->drb_id;
    snap.flow[snap.count].qos=oran_rc_snapshot_fill_e1_qos(&q->qos);
    snap.count++;
  }
  if (snap.count!=4)
    return false;
  oran_rc_e1_request *forward=calloc(1,sizeof(*forward));
  oran_rc_e1_request *reverse=calloc(1,sizeof(*reverse));
  bool ok=forward && reverse && oran_rc_build_e1(&snap,false,forward) &&
    oran_rc_build_e1(&snap,true,reverse) &&
    oran_rc_direct_mapping_only(&forward->req) &&
    oran_rc_direct_mapping_only(&reverse->req);
  if (ok) {
    for (int i=0;i<snap.count;i++) {
      LOG_I(NR_RRC,"OAI_RC_RRC_SNAPSHOT_FLOW qfi=%ld drb=%ld fiveqi=%ld\n",
            (long)snap.flow[i].qos.qfi,snap.flow[i].drb,
            (long)snap.flow[i].qos.qos_params.qos_characteristics.non_dynamic.fiveqi);
    }
    for(int rev=0;rev<2;rev++){
      const oran_rc_e1_request *r=rev?reverse:forward;
      for(int i=0;i<2;i++){
        const DRB_nGRAN_to_mod_t *d=&r->pdu.DRBnGRanModList[i];
        for(int j=0;j<d->numQosFlowsMod;j++)
          LOG_I(NR_RRC,"OAI_RC_RRC_PLAN reverse=%d drb=%ld qfi=%ld\n",rev,d->id,(long)d->qosFlows[j].qfi);
      }
    }
    LOG_I(NR_RRC,"OAI_RC_RRC_SNAPSHOT_READY ue=%u session=%ld assoc=-1 count=%d mutation=0\n",
          ue->rrc_ue_id,snap.session,snap.count);
  }
  free(forward);
  free(reverse);
  return ok;
}
'''
s=one(s,"mui_t rrc_gNB_mui = 0;","mui_t rrc_gNB_mui = 0;\n"+adapter+"\n"+guard+"\n"+converter+"\n"+handler)
anchor='  LOG_I(NR_RRC, "OAI_RC_PREVIEW_CANDIDATE ue=%u session=%d qfi=%u source=%d target=%d direction=%u mutation=0\\n",'
s=one(s,anchor,'  reason = "snapshot_or_mapping_shape_invalid";\n  if (!oran_rc_snapshot_preview(ue, session, source->drb_id, target->drb_id, req->qfi, req->direction))\n    goto reject;\n'+anchor)
p.write_text(s)
data=json.loads(receipt.read_text())
data.update(rrc_snapshot_source_prepared=True,rrc_snapshot_source_sha256=hashlib.sha256(s.encode()).hexdigest(),rrc_snapshot_converter_sha256=hashlib.sha256(converter.encode()).hexdigest(),direct_route_source_prepared=True,live_rc=False,exclusive_ownership_qualified=False)
receipt.write_text(json.dumps(data,indent=2)+"\n")
print(json.dumps(data))
