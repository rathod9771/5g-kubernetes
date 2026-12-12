#!/usr/bin/env python3
"""Apply previously tested copy fix and log actual applied scheduler state."""
from pathlib import Path
import subprocess
import sys
import hashlib
root=Path(sys.argv[1])
subprocess.run([sys.executable,str(Path(__file__).with_name("oran_srsran_rc_scheduler_state.py")),"fix",str(root)],check=True)
p=root/"lib/scheduler/ue_context/ue.cpp"
raw=p.read_text()
anchor="  reconf_ongoing = false;\n  reestablished  = false;\n}"
if raw.count(anchor)!=1: raise RuntimeError("Scheduler applied hook drift")
updated=raw.replace(anchor,anchor[:-1]+'''  const auto& rc_state = get_pcell().cfg().rrm_cfg();
  logger.info("ORAN_RC_SCHED_STATE ue={} dl_min={} dl_max={} ul_min={} ul_max={}",
              fmt::underlying(ue_index), rc_state.pdsch_grant_size_limits.start(),
              rc_state.pdsch_grant_size_limits.stop(), rc_state.pusch_grant_size_limits.start(),
              rc_state.pusch_grant_size_limits.stop());
}''',1)
p.write_text(updated)
print("RC_APPLIED_HOOK_SHA256="+hashlib.sha256(p.read_bytes()).hexdigest())
