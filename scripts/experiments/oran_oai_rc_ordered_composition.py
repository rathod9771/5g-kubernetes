#!/usr/bin/env python3
"""Actual E1 ABI + pinned CU-UP mapping block + extracted SDAP functions.
Single-threaded component, not a live transaction or locking qualification.
"""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

root,fixture,out=map(Path,sys.argv[1:])
out.mkdir(parents=True,exist_ok=True)
here=Path(__file__).resolve().parent
pin="31eb466a7d598a7f0a8850b0a7405dca16290b9a"
if subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()!=pin:
    raise RuntimeError("wrong source pin")
src=fixture.read_text()
def one(s,a,b):
    if s.count(a)!=1: raise RuntimeError("fixture/source drift: "+a)
    return s.replace(a,b,1)
src=one(src,"typedef unsigned long ue_id_t;","")
src=one(src,"#define MAX_DRBS_PER_UE 32","")
src=one(src,"int main(void) {","static int prior_sdap_cases(void) {")
src='#include "e1ap_messages_types.h"\n'+src
up=(root/"openair2/LAYER2/nr_pdcp/cucp_cuup_handler.c").read_text()
start=up.index("      if (to_modif->numQosFlowsMod > 0) {")
end=up.index("\n      if (to_modif->pdcp_config",start)
block=up[start:end].strip()
if not block.endswith("}") or "nr_sdap_entity_update_qos_flows(req->gNB_cu_up_ue_id," not in block:
    raise RuntimeError("CU-UP mapping block drift")
test=(here/"oran_oai_rc_ordered_composition_test.c").read_text()
test=one(test,"/* INSERT_PINNED_MAPPING_BLOCK */",block)
generated=out/"ordered.c"
generated.write_text(src+"\n"+test)
subprocess.run(["cc","-std=gnu11","-O1","-g","-Wall","-Wextra","-fsanitize=address,undefined","-fno-omit-frame-pointer","-fno-pie","-no-pie","-I",str(root),"-I",str(root/"openair2/COMMON"),"-I",str(here),str(generated),"-o",str(out/"ordered")],check=True)
log=subprocess.check_output([str(out/"ordered")],text=True)
print(log,flush=True)
cases=[l.split()[-1] for l in log.splitlines() if l.startswith("OAI_RC_ORDER_CASE ")]
expected="baseline old_order_gap old_order_fallback old_order_final restored_after_negative forward_first_no_gap forward_complete reverse_first_no_gap reverse_complete independent_isolation missing_entity_echo_not_success stale_snapshot_not_success".split()
if cases!=expected:
    raise RuntimeError("incomplete ordered composition evidence")
data={"status":"OAI_RC_ORDERED_MAPPING_COMPONENT_PASS","cases":cases,"source_pin":pin,"cuup_block_sha256":hashlib.sha256(block.encode()).hexdigest(),"actual_e1_abi":True,"extracted_sdap_functions":True,"fixture_sdap_types":True,"live_rc":False,"concurrent_mapping_safety":False,"production_decision":"NO_GO"}
(out/"receipt.json").write_text(json.dumps(data,indent=2)+"\n")
print(json.dumps(data),flush=True)
