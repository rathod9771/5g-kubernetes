# R41.3B.1a — List-schema compatibility and evidence-gate diagnostics

R41.3B.1 returned ValueError on Dell. Exact failing gate is unknown. The previous module requires resource-specific list wrappers; generic v1 List responses are now accepted only with explicit matching v1 item types. Other inventory, timing, identity, and governance checks remain intact. Safe error output identifies static gate names or allowlisted source frames, never exception text from dependencies. Original module retained. No alarm, journal, workload, or recovery changes. Service candidates remain hypotheses.

Run the new module from the Dell repository using --inspect-live-readonly. Exit 2 means not qualified; inspect failed_gate and source_frames. No automatic retry or fallback.
