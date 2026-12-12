#!/usr/bin/env python3
"""Research-only additions to pinned upstream DU test fixture. No runtime code edits."""
import hashlib
import subprocess
import sys
from pathlib import Path

PIN="11c9bbabb69873752500d676f55e0034f6caa5c5"
root=Path(sys.argv[1])
if subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()!=PIN:
    raise RuntimeError("Unexpected source pin")
p=root/"tests/unittests/du_manager/procedures/du_ue_ric_configuration_procedure_test.cpp"
raw=p.read_text()
for anchor in (
    "class du_ue_ric_config_tester",
    "mac.wait_ue_reconf.result = mac_ue_reconfiguration_response{test_ue->ue_index, true};",
    "ASSERT_TRUE(proc_result()->max_prb_alloc_result);"):
    if anchor not in raw:
        raise RuntimeError("Pinned test fixture drift: "+anchor)
tests=r'''
TEST_F(du_ue_ric_config_tester, oran_rc_empty_policy_is_rejected_before_mac)
{
  du_mac_sched_control_config config_req;
  config_req.ue_id = test_ue->f1ap_ue_id;
  start_procedure(config_req);
  ASSERT_TRUE(proc_result().has_value());
  ASSERT_FALSE(proc_result()->max_prb_alloc_result);
  ASSERT_FALSE(proc_result()->min_prb_alloc_result);
  ASSERT_FALSE(mac.last_ue_reconf_msg.has_value());
}

TEST_F(du_ue_ric_config_tester, oran_rc_mac_rejection_is_not_success)
{
  du_mac_sched_control_config config_req;
  config_req.ue_id = test_ue->f1ap_ue_id;
  rrm_policy_ratio_group pol;
  pol.min_prb_policy_ratio = 5;
  pol.max_prb_policy_ratio = 25;
  pol.ded_prb_policy_ratio = 0;
  config_req.rrm_policy_ratio_list.push_back(pol);
  start_procedure(config_req);
  ASSERT_TRUE(mac.last_ue_reconf_msg.has_value());
  ASSERT_FALSE(proc_result().has_value());
  mac.wait_ue_reconf.result = mac_ue_reconfiguration_response{test_ue->ue_index, false};
  mac.wait_ue_reconf.ready_ev.set();
  ASSERT_TRUE(proc_result().has_value());
  ASSERT_FALSE(proc_result()->max_prb_alloc_result);
  ASSERT_FALSE(proc_result()->min_prb_alloc_result);
}

TEST_F(du_ue_ric_config_tester, oran_rc_restrictive_policy_maps_to_both_grant_limits)
{
  du_mac_sched_control_config config_req;
  config_req.ue_id = test_ue->f1ap_ue_id;
  rrm_policy_ratio_group pol;
  pol.min_prb_policy_ratio = 0;
  pol.max_prb_policy_ratio = 25;
  pol.ded_prb_policy_ratio = 0;
  config_req.rrm_policy_ratio_list.push_back(pol);
  unsigned nof_prbs = get_max_Nprb(params.ran.cells[0].dl_carrier.carrier_bw_mhz,
                                  params.ran.cells[0].scs_common,
                                  band_helper::get_freq_range(params.ran.cells[0].dl_carrier.band));
  start_procedure(config_req);
  ASSERT_TRUE(mac.last_ue_reconf_msg.has_value());
  ASSERT_TRUE(mac.last_ue_reconf_msg->sched_cfg.res_alloc_cfg.has_value());
  prb_interval expected{0, static_cast<int>(nof_prbs / 4)};
  ASSERT_EQ(mac.last_ue_reconf_msg->sched_cfg.res_alloc_cfg->pdsch_grant_size_limits, expected);
  ASSERT_EQ(mac.last_ue_reconf_msg->sched_cfg.res_alloc_cfg->pusch_grant_size_limits, expected);
  ASSERT_FALSE(proc_result().has_value());
  mac.wait_ue_reconf.result = mac_ue_reconfiguration_response{test_ue->ue_index, true};
  mac.wait_ue_reconf.ready_ev.set();
  ASSERT_TRUE(proc_result().has_value());
  ASSERT_TRUE(proc_result()->max_prb_alloc_result);
  ASSERT_TRUE(proc_result()->min_prb_alloc_result);
}

TEST_F(du_ue_ric_config_tester, oran_rc_relaxed_policy_maps_to_full_grant_range)
{
  du_mac_sched_control_config config_req;
  config_req.ue_id = test_ue->f1ap_ue_id;
  rrm_policy_ratio_group pol;
  pol.min_prb_policy_ratio = 0;
  pol.max_prb_policy_ratio = 100;
  pol.ded_prb_policy_ratio = 0;
  config_req.rrm_policy_ratio_list.push_back(pol);
  unsigned nof_prbs = get_max_Nprb(params.ran.cells[0].dl_carrier.carrier_bw_mhz,
                                  params.ran.cells[0].scs_common,
                                  band_helper::get_freq_range(params.ran.cells[0].dl_carrier.band));
  start_procedure(config_req);
  ASSERT_TRUE(mac.last_ue_reconf_msg.has_value());
  ASSERT_TRUE(mac.last_ue_reconf_msg->sched_cfg.res_alloc_cfg.has_value());
  prb_interval expected{0, static_cast<int>(nof_prbs)};
  ASSERT_EQ(mac.last_ue_reconf_msg->sched_cfg.res_alloc_cfg->pdsch_grant_size_limits, expected);
  ASSERT_EQ(mac.last_ue_reconf_msg->sched_cfg.res_alloc_cfg->pusch_grant_size_limits, expected);
  ASSERT_FALSE(proc_result().has_value());
  mac.wait_ue_reconf.result = mac_ue_reconfiguration_response{test_ue->ue_index, true};
  mac.wait_ue_reconf.ready_ev.set();
  ASSERT_TRUE(proc_result().has_value());
  ASSERT_TRUE(proc_result()->max_prb_alloc_result);
  ASSERT_TRUE(proc_result()->min_prb_alloc_result);
}
'''
if "oran_rc_empty_policy_is_rejected_before_mac" in raw:
    raise RuntimeError("Patch already applied")
p.write_text(raw+"\n"+tests)
print("UPSTREAM_TEST_BEFORE="+hashlib.sha256(raw.encode()).hexdigest())
print("UPSTREAM_TEST_AFTER="+hashlib.sha256(p.read_bytes()).hexdigest())
print("ADDED_NATIVE_DU_TESTS=4")
