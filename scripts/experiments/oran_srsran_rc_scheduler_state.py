#!/usr/bin/env python3
"""Reproduce and test a narrow RRM-state copy omission in pinned srsRAN."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import xml.etree.ElementTree as ET

PIN="11c9bbabb69873752500d676f55e0034f6caa5c5"
TEST="tests/unittests/scheduler/ue_scheduling/ue_configuration_test.cpp"
IMPL="lib/scheduler/config/ue_configuration.cpp"
EXPECTED={
    "oran_rc_same_ue_restrict_and_restore":False,
    "oran_rc_copy_preserves_rrm_state":True,
    "oran_rc_unrelated_reconfiguration_preserves_rrm_state":True,
}

TESTS=r'''
TEST_F(ue_configuration_test, oran_rc_same_ue_restrict_and_restore)
{
  cell_cfg_db.emplace(to_du_cell_index(0), std::make_unique<cell_configuration>(sched_cfg, msg));
  cfg_pool.add_cell(msg);
  ue_configuration baseline{ue_create_msg.ue_index, ue_create_msg.crnti, cell_cfg_db, cfg_pool.add_ue(ue_create_msg)};
  ue u{ue_creation_command{baseline, ue_create_msg.starts_in_fallback, cell_harqs}};
  const auto original = u.get_pcell().cfg().rrm_cfg();
  sched_ue_reconfiguration_message restrict_req{};
  restrict_req.ue_index = ue_create_msg.ue_index;
  restrict_req.crnti = ue_create_msg.crnti;
  restrict_req.cfg.res_alloc_cfg = original;
  restrict_req.cfg.res_alloc_cfg->pdsch_grant_size_limits = {0, 10};
  restrict_req.cfg.res_alloc_cfg->pusch_grant_size_limits = {0, 10};
  ASSERT_NE(original.pdsch_grant_size_limits, restrict_req.cfg.res_alloc_cfg->pdsch_grant_size_limits);
  ASSERT_NE(original.pusch_grant_size_limits, restrict_req.cfg.res_alloc_cfg->pusch_grant_size_limits);
  ue_configuration restricted{baseline};
  restricted.update(cell_cfg_db, cfg_pool.reconf_ue(restrict_req));
  u.handle_reconfiguration_request(ue_reconf_command{restricted}, false);
  u.handle_config_applied();
  ASSERT_EQ(restricted.ue_index, baseline.ue_index);
  ASSERT_EQ(restricted.crnti, baseline.crnti);
  ASSERT_EQ(u.get_pcell().cfg().rrm_cfg().pdsch_grant_size_limits, prb_interval(0, 10));
  ASSERT_EQ(u.get_pcell().cfg().rrm_cfg().pusch_grant_size_limits, prb_interval(0, 10));

  sched_ue_reconfiguration_message restore_req{};
  restore_req.ue_index = baseline.ue_index;
  restore_req.crnti = baseline.crnti;
  restore_req.cfg.res_alloc_cfg = original;
  ue_configuration restored{restricted};
  restored.update(cell_cfg_db, cfg_pool.reconf_ue(restore_req));
  u.handle_reconfiguration_request(ue_reconf_command{restored}, false);
  u.handle_config_applied();
  ASSERT_EQ(restored.ue_index, baseline.ue_index);
  ASSERT_EQ(restored.crnti, baseline.crnti);
  ASSERT_EQ(u.get_pcell().cfg().rrm_cfg().pdsch_grant_size_limits, original.pdsch_grant_size_limits);
  ASSERT_EQ(u.get_pcell().cfg().rrm_cfg().pusch_grant_size_limits, original.pusch_grant_size_limits);
  ASSERT_EQ(u.get_pcell().cfg().rrm_cfg().max_pdsch_harq_retxs, original.max_pdsch_harq_retxs);
  ASSERT_EQ(u.get_pcell().cfg().rrm_cfg().max_pusch_harq_retxs, original.max_pusch_harq_retxs);
}

TEST_F(ue_configuration_test, oran_rc_copy_preserves_rrm_state)
{
  cell_cfg_db.emplace(to_du_cell_index(0), std::make_unique<cell_configuration>(sched_cfg, msg));
  cfg_pool.add_cell(msg);
  auto& rrm = ue_create_msg.cfg.res_alloc_cfg.emplace();
  rrm.pdsch_grant_size_limits = {0, 10};
  rrm.pusch_grant_size_limits = {0, 12};
  rrm.max_pdsch_harq_retxs = 2;
  rrm.max_pusch_harq_retxs = 3;
  ue_configuration baseline{ue_create_msg.ue_index, ue_create_msg.crnti, cell_cfg_db, cfg_pool.add_ue(ue_create_msg)};
  ASSERT_EQ(baseline.pcell_cfg().rrm_cfg().pdsch_grant_size_limits, rrm.pdsch_grant_size_limits);
  ASSERT_EQ(baseline.pcell_cfg().rrm_cfg().pusch_grant_size_limits, rrm.pusch_grant_size_limits);
  ue_configuration copied{baseline};
  EXPECT_EQ(copied.pcell_cfg().rrm_cfg().pdsch_grant_size_limits, rrm.pdsch_grant_size_limits) << "RRM_COPY_OMISSION";
  EXPECT_EQ(copied.pcell_cfg().rrm_cfg().pusch_grant_size_limits, rrm.pusch_grant_size_limits) << "RRM_COPY_OMISSION";
  EXPECT_EQ(copied.pcell_cfg().rrm_cfg().max_pdsch_harq_retxs, rrm.max_pdsch_harq_retxs) << "RRM_COPY_OMISSION";
  EXPECT_EQ(copied.pcell_cfg().rrm_cfg().max_pusch_harq_retxs, rrm.max_pusch_harq_retxs) << "RRM_COPY_OMISSION";
}

TEST_F(ue_configuration_test, oran_rc_unrelated_reconfiguration_preserves_rrm_state)
{
  cell_cfg_db.emplace(to_du_cell_index(0), std::make_unique<cell_configuration>(sched_cfg, msg));
  cfg_pool.add_cell(msg);
  auto& rrm = ue_create_msg.cfg.res_alloc_cfg.emplace();
  rrm.pdsch_grant_size_limits = {0, 10};
  rrm.pusch_grant_size_limits = {0, 12};
  ue_configuration baseline{ue_create_msg.ue_index, ue_create_msg.crnti, cell_cfg_db, cfg_pool.add_ue(ue_create_msg)};
  ue u{ue_creation_command{baseline, ue_create_msg.starts_in_fallback, cell_harqs}};
  ASSERT_EQ(u.get_pcell().cfg().rrm_cfg().pdsch_grant_size_limits, rrm.pdsch_grant_size_limits);
  ASSERT_EQ(u.get_pcell().cfg().rrm_cfg().pusch_grant_size_limits, rrm.pusch_grant_size_limits);

  sched_ue_reconfiguration_message recfg{};
  recfg.ue_index = baseline.ue_index;
  recfg.crnti = baseline.crnti;
  recfg.cfg.lc_config_list = ue_create_msg.cfg.lc_config_list;
  recfg.cfg.lc_config_list->push_back(config_helpers::create_default_logical_channel_config(uint_to_lcid(4)));
  ASSERT_FALSE(recfg.cfg.res_alloc_cfg.has_value());
  ue_configuration next{baseline};
  next.update(cell_cfg_db, cfg_pool.reconf_ue(recfg));
  u.handle_reconfiguration_request(ue_reconf_command{next}, false);
  u.handle_config_applied();
  EXPECT_EQ(u.get_pcell().cfg().rrm_cfg().pdsch_grant_size_limits, rrm.pdsch_grant_size_limits) << "RRM_COPY_OMISSION";
  EXPECT_EQ(u.get_pcell().cfg().rrm_cfg().pusch_grant_size_limits, rrm.pusch_grant_size_limits) << "RRM_COPY_OMISSION";
}
'''

def source(root, mode):
    if subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()!=PIN:
        raise RuntimeError("Unexpected source pin")
    p=root/(TEST if mode=="tests" else IMPL)
    raw=p.read_text()
    if mode=="tests":
        if "oran_rc_same_ue_restrict_and_restore" in raw or "class ue_configuration_test" not in raw:
            raise RuntimeError("Test fixture drift")
        updated=raw+"\n"+TESTS
    else:
        anchor="  nof_dl_ports(other.nof_dl_ports)\n{\n  reconfigure(other.cell_ded);\n}"
        if raw.count(anchor)!=1:
            raise RuntimeError("Scheduler copy constructor drift")
        updated=raw.replace(anchor,"  nof_dl_ports(other.nof_dl_ports),\n  ue_res_alloc_cfg(other.ue_res_alloc_cfg)\n{\n  reconfigure(other.cell_ded);\n}",1)
    p.write_text(updated)
    print(json.dumps({"mode":mode,"path":str(p.relative_to(root)),"before":hashlib.sha256(raw.encode()).hexdigest(),"after":hashlib.sha256(updated.encode()).hexdigest()}))

def verify(root,mode):
    p=root/(mode+".xml")
    cases=ET.parse(p).getroot().findall(".//testcase")
    selected={c.attrib["name"]:c for c in cases if c.attrib["name"] in EXPECTED}
    if set(selected)!=set(EXPECTED) or len(cases)!=len(selected):
        raise RuntimeError("Missing or unexpected test cases")
    failures=[]
    for name,c in selected.items():
        if c.get("status")!="run" or c.get("result")!="completed" or c.find("skipped") is not None or c.find("error") is not None:
            raise RuntimeError("Incomplete native test "+name)
        f=c.findall("failure")
        should_fail=EXPECTED[name] if mode=="baseline" else False
        if bool(f)!=should_fail:
            raise RuntimeError("Unexpected outcome "+name)
        if f:
            if not all("RRM_COPY_OMISSION" in (x.get("message","")+(x.text or "")) for x in f):
                raise RuntimeError("Unrelated baseline failure "+name)
            failures.append(name)
    result={"mode":mode,"passed":len(cases)-len(failures),"expected_failures":failures,"xml_sha256":hashlib.sha256(p.read_bytes()).hexdigest()}
    (root/(mode+".json")).write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(result))
    if mode=="corrected":
        baseline=json.loads((root/"baseline.json").read_text())
        receipt={"status":"SRSRAN_NATIVE_RRM_STATE_REPRODUCTION_AND_REPAIR_PASS","source_sha":os.environ.get("GITHUB_SHA"),
                 "pin":PIN,"baseline":baseline,"corrected":result,
                 "same_ue_scheduler_object_restoration":True,"live_e2_control":False,"live_grant_effect":False,
                 "production_decision":"NO_GO"}
        (root/"receipt.json").write_text(json.dumps(receipt,indent=2)+"\n")
        print(json.dumps(receipt))

if __name__=="__main__":
    ap=argparse.ArgumentParser()
    ap.add_argument("mode",choices=["tests","fix","baseline","corrected"])
    ap.add_argument("root",type=Path)
    a=ap.parse_args()
    if a.mode in ("tests","fix"):
        source(a.root,a.mode)
    else:
        verify(a.root,a.mode)
