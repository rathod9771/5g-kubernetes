#!/usr/bin/env python3
"""Prepare an isolated integrated-CU per-invocation response route; no RRC caller."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

PIN = "31eb466a7d598a7f0a8850b0a7405dca16290b9a"
root, receipt = map(Path, sys.argv[1:])
here = Path(__file__).resolve().parent
if subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()!=PIN:
    raise RuntimeError("source pin mismatch")
base = root/"openair2/LAYER2/nr_pdcp"
source_path = base/"cucp_cuup_handler.c"
header_path = base/"cucp_cuup_handler.h"
source, header = source_path.read_text(), header_path.read_text()
def one(s, old, new):
    if s.count(old)!=1:
        raise RuntimeError("source drift: "+old[:120])
    return s.replace(old,new,1)
guard=(here/"oran_oai_rc_direct_guard.h").read_text().replace('#include "e1ap_messages_types.h"','#include "openair2/COMMON/e1ap_messages_types.h"')
source=one(source,'#include "openair3/ocp-gtpu/gtp_itf.h"','#include "openair3/ocp-gtpu/gtp_itf.h"\n\n'+guard)
source=one(source,"void e1_bearer_context_modif(const e1ap_bearer_mod_req_t *req)\n{",
           "static void e1_bearer_context_modif_impl(const e1ap_bearer_mod_req_t *req, e1_rc_direct_reply_t reply, void *opaque)\n{")
source=one(source,"  get_e1_if()->bearer_modif_response(&modif);\n  free_e1ap_context_mod_response(&modif);\n}",
           "  reply(&modif, opaque);\n  free_e1ap_context_mod_response(&modif);\n}")
wrappers=r'''
/* Normal dispatch retains the original interface and response semantics. */
static void e1_normal_modif_reply(const e1ap_bearer_modif_resp_t *resp, void *opaque)
{
  (void)opaque;
  get_e1_if()->bearer_modif_response(resp);
}
void e1_bearer_context_modif(const e1ap_bearer_mod_req_t *req)
{
  e1_bearer_context_modif_impl(req, e1_normal_modif_reply, NULL);
}
/* No live caller yet. Caller must prove RRC ownership and SDAP serialization.
 * The callback sees a borrowed response only during this invocation.
 * True means dispatched, never successful mapping or RRC completion. */
bool e1_bearer_context_modif_rc_direct(const e1ap_bearer_mod_req_t *req,
                                      e1_rc_direct_reply_t reply, void *opaque)
{
  if (e1_used() || !reply || !opaque || !oran_rc_direct_mapping_only(req))
    return false;
  e1_bearer_context_modif_impl(req, reply, opaque);
  return true;
}
'''
source=one(source,"\nstatic void remove_ue_e1(const uint32_t ue_id)","\n"+wrappers+"\nstatic void remove_ue_e1(const uint32_t ue_id)")
header=one(header,"struct e1ap_bearer_mod_req_s;","struct e1ap_bearer_mod_req_s;\nstruct e1ap_bearer_modif_resp_s;\ntypedef void (*e1_rc_direct_reply_t)(const struct e1ap_bearer_modif_resp_s *, void *);")
header=one(header,"void e1_bearer_context_modif(const struct e1ap_bearer_mod_req_s *req);","void e1_bearer_context_modif(const struct e1ap_bearer_mod_req_s *req);\n/* Experimental direct route, not authorized for use without exclusive ownership. */\nbool e1_bearer_context_modif_rc_direct(const struct e1ap_bearer_mod_req_s *req, e1_rc_direct_reply_t reply, void *opaque);")
source_path.write_text(source)
header_path.write_text(header)
receipt.parent.mkdir(parents=True,exist_ok=True)
(receipt.parent/"rc-direct-wrappers.inc").write_text(wrappers)
data={"status":"OAI_RC_DIRECT_RESPONSE_SOURCE_PREPARED","pin":PIN,"source_sha256":hashlib.sha256(source.encode()).hexdigest(),"header_sha256":hashlib.sha256(header.encode()).hexdigest(),"wrappers_sha256":hashlib.sha256(wrappers.encode()).hexdigest(),"live_caller":False,"exclusive_ownership_qualified":False,"live_rc":False,"production_decision":"NO_GO"}
receipt.write_text(json.dumps(data,indent=2)+"\n")
print(json.dumps(data))
