#!/usr/bin/env python3
"""Log actual allocated RB cardinality in the pinned scheduler, not requested quota."""
import hashlib
from pathlib import Path
import subprocess
import sys
root=Path(sys.argv[1])
subprocess.run([sys.executable,str(Path(__file__).with_name("oran_rc_scheduler_runtime_overlay.py")),str(root)],check=True)
p=root/"lib/scheduler/ue_scheduling/ue_cell_grid_allocator.cpp"
raw=p.read_text()
for anchor,body in [
("  grant.h_dl.save_grant_params(pdsch_sched_ctx, msg);",'''  if (not is_retx and ue_cell_cfg.rrm_cfg().pdsch_grant_size_limits.stop() <= 51) {
    logger.info("ORAN_RC_NEW_GRANT ue={} dir=DL cap={} prbs={}",
                fmt::underlying(u.ue_index), ue_cell_cfg.rrm_cfg().pdsch_grant_size_limits.stop(),
                crbs.first.length() + crbs.second.length());
  }'''),
("  grant.h_ul.save_grant_params(pusch_sched_ctx, msg.pusch_cfg);",'''  if (not is_retx and ue_cell_cfg.rrm_cfg().pusch_grant_size_limits.stop() <= 51) {
    logger.info("ORAN_RC_NEW_GRANT ue={} dir=UL cap={} prbs={}",
                fmt::underlying(u.ue_index), ue_cell_cfg.rrm_cfg().pusch_grant_size_limits.stop(), crbs.length());
  }''')]:
    if raw.count(anchor)!=1: raise RuntimeError("Scheduler allocation hook drift: "+anchor)
    raw=raw.replace(anchor,anchor+"\n"+body,1)
p.write_text(raw)
print("RC_GRANT_HOOK_SHA256="+hashlib.sha256(p.read_bytes()).hexdigest())
