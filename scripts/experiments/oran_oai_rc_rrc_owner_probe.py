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
/* Only accessed on TASK_RRC_GNB. Stack-scoped synchronous read-only probe,
 * not a reservation across ITTI messages or an asynchronous RC owner. */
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
  if(ok)
    LOG_I(NR_RRC,"OAI_RC_OWNER_READONLY_PROBE ue=%u session=%ld generation=%lu count=%d stable=1 mutation=0\n",
          ue->rrc_ue_id,snap->session,(unsigned long)gen1,snap->count);
  oran_rc_owner_probe_active=false;
  return ok;
}
'''
s=one(s,"static bool oran_rc_snapshot_preview(",guard+"\nstatic bool oran_rc_snapshot_preview(")
s=one(s,"  if (snap.count!=4)\n    return false;","  if (snap.count!=4 || !oran_rc_owner_probe(ue,&snap))\n    return false;")
p.write_text(s)
data=json.loads(receipt.read_text())
data.update(sdap_lifetime_overlay=True,rrc_owner_probe_source=True,rrc_owner_probe_sha256=hashlib.sha256(s.encode()).hexdigest(),live_rc=False,exclusive_ownership_qualified=False)
receipt.write_text(json.dumps(data,indent=2)+"\n")
print(json.dumps(data),flush=True)
