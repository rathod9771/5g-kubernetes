#!/usr/bin/env python3
"""Pinned CU-UP PLMN overlay and capability audit; only synthetic CI PLMN."""
import hashlib
import subprocess
import sys
from pathlib import Path

root=Path(sys.argv[1])
pin="11c9bbabb69873752500d676f55e0034f6caa5c5"
if subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()!=pin:
    raise RuntimeError("Unexpected srsRAN source")
provider=(root/"lib/e2/e2sm/e2sm_kpm/e2sm_kpm_cu_meas_provider_impl.cpp").read_text()
for anchor in (
    "e2sm_kpm_cu_cp_meas_provider_impl::e2sm_kpm_cu_cp_meas_provider_impl() : e2sm_kpm_cu_meas_provider_impl() {}",
    '"DRB.PdcpReordDelayUl"',
    '"DRB.PacketSuccessRateUlgNBUu"'):
    if provider.count(anchor)!=1:
        raise RuntimeError("Pinned measurement capability changed: "+anchor)
p=root/"apps/units/o_cu_up/o_cu_up_builder.cpp"
raw=p.read_text()
anchor="  config.cu_up_cfg     = generate_cu_up_config(unit_cfg.cu_up_cfg);"
if raw.count(anchor)!=1:
    raise RuntimeError("Pinned CU-UP config changed")
updated=raw.replace(anchor,anchor+'\n  // Synthetic isolated 20893 PLMN: align CU-UP E2 identity to this CI core.\n  config.cu_up_cfg.plmn = "20893";',1)
p.write_text(updated)
print("CU_CP_KPM_PROVIDER_NO_REGISTERED_METRICS")
print("CU_UP_KPM_METRICS=DRB.PdcpReordDelayUl,DRB.PacketSuccessRateUlgNBUu")
print("CU_UP_EXPERIMENTAL_PLMN=20893")
print("CU_UP_BUILDER_BEFORE="+hashlib.sha256(raw.encode()).hexdigest())
print("CU_UP_BUILDER_AFTER="+hashlib.sha256(updated.encode()).hexdigest())
