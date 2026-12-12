# Stage 28B1 — Scheduler state persistence

Stage 28A run 48957573097 passed 14 native tests (4 E2, 7 DU, 3 scheduler). Source inspection at srsRAN 11c9bbabb69873752500d676f55e0034f6caa5c5 found the ue_cell_configuration copy constructor omits ue_res_alloc_cfg, while sched_config_manager::update_ue copies current UE configuration before applying a delta. A delta without res_alloc_cfg may therefore lose a prior grant limit. This is a source-level defect candidate pending executable reproduction, not yet a runtime finding.

The new workflow requires the unmodified source to reproduce exactly two expected state-copy failures and a successful explicit restrict/restore fixture. It then applies one experimental member-copy initializer, rebuilds, and requires all three new tests and the original UE configuration fixtures to pass. Tests read the actual scheduler UE configuration object, not a control acknowledgement. The experiment does not establish actual live grant changes or E2 request/response evidence, and does not claim aggregate slice policy support.

No canonical runtime source, Helm deployment, host or production image is updated. Live E2SM-RC control remains pending. Full E2 identity audit and KPM latency remain unqualified.
