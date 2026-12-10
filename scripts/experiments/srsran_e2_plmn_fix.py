#!/usr/bin/env python3
"""Narrow experimental source patch for pinned srsRAN 25.04 CU E2 identity."""
import pathlib
import sys

def patch(source):
    p = pathlib.Path(source)/"apps/units/o_cu_cp/o_cu_cp_builder.cpp"
    raw = p.read_text()
    anchor = "    o_cu_cp_cfg.e2ap_config             = generate_e2_config(unit_cfg.e2_cfg, cucp_unit_cfg.gnb_id);"
    if raw.count(anchor) != 1:
        raise RuntimeError("Pinned E2 config builder changed")
    replacement = anchor + """
    // Select the primary configured AMF tracking-area PLMN, not E2's 00101 default.
    const auto& e2_tas = cucp_unit_cfg.amf_config.amf.supported_tas;
    srsran_assert(!e2_tas.empty() && !e2_tas.front().plmn_list.empty(), "Missing E2 primary PLMN");
    o_cu_cp_cfg.e2ap_config.plmn = e2_tas.front().plmn_list.front().plmn_id;"""
    p.write_text(raw.replace(anchor,replacement,1))

if __name__ == "__main__":
    patch(sys.argv[1])
