#!/usr/bin/env python3
"""Readback tests using actual extracted w25 mapping functions, fixture types."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
fixture, out = map(Path, sys.argv[1:])
out.mkdir(parents=True,exist_ok=True)
here = Path(__file__).resolve().parent
source = fixture.read_text()
anchor = "int main(void) {"
if source.count(anchor) != 1:
    raise RuntimeError("SDAP fixture main drift")
source = source.replace(anchor, "static int prior_sdap_cases(void) {", 1)
test = (here/"oran_oai_rc_sdap_readback_test.c").read_text()
test = test.replace("int main(void) {", "int main(void) {\n  assert(prior_sdap_cases()==0);", 1)
generated = out/"readback.c"
generated.write_text(source+"\n"+test)
binary = out/"readback"
subprocess.run(["cc","-std=c11","-O1","-g","-Wall","-Wextra","-fsanitize=address,undefined","-fno-omit-frame-pointer","-fno-pie","-no-pie","-I",str(here),str(generated),"-o",str(binary)],check=True)
log = subprocess.check_output([str(binary)],text=True)
print(log,flush=True)
cases = [line.split()[-1] for line in log.splitlines() if line.startswith("OAI_RC_READBACK_CASE ")]
expected = "baseline other_entities missing_ue missing_session default_fallback_not_explicit candidate reject_default reject_wrong_source reject_last_flow reject_empty_target reject_alias unchanged_not_success partial_not_success forward reverse_candidate unexpected_mapping wrong_role reverse isolation disabled_sdap wrong_entity_role disappeared_entity".split()
if cases != expected:
    raise RuntimeError("Incomplete independent readback proof")
receipt = {"status":"OAI_RC_SDAP_READBACK_COMPONENT_PASS","cases":cases,"fixture_sha256":hashlib.sha256(fixture.read_bytes()).hexdigest(),"helper_sha256":hashlib.sha256((here/"oran_oai_rc_sdap_readback.h").read_bytes()).hexdigest(),"actual_extracted_sdap_functions":True,"fixture_types":True,"live_readback":False,"exclusive_ownership_qualified":False,"live_rc":False,"production_decision":"NO_GO"}
(out/"receipt.json").write_text(json.dumps(receipt,indent=2)+"\n")
print(json.dumps(receipt),flush=True)
