R41 persistent observe-only research monitor — Dell migration, 2026-12-19
Baseline: 4014cf4f3fddb48813262293696aba5fb9694948

Run as administrator (not root) from /home/administrator/rajdeep/dell-fresh-installer.
Unpack this archive to a private folder. Run sha256sum -c SHA256SUMS, then
python3 -B r41_permanent_monitor.py --self-test
and invoke the installer using the Dell ran-selector virtualenv with
--install ENABLE_PERSISTENT_OBSERVE_ONLY.

This is a migration installer for the existing qualified Dell checkout and user
systemd canary. It verifies the 204-file manifest from the qualified GitHub
worktree, original launcher and exact unit templates. It installs a second
service drop-in, not another timer or collector. It retains the original
activation descriptor; persistent authorization is a separate private file.
The new launcher checks source integrity, governance, SQLite and full audit
integrity, disk and journal size before and after collection. It uses the
existing serial collector and scheduler. Missing source evidence is reported
DEGRADED, not complete; existing persistence rules remain unchanged. Other
process failures are treated conservatively as safety stops. Pressure skips
are explicit. No Kubernetes workload writes, OSM lifecycle changes, fault
injections or autonomous recovery are performed.

Backup: first successful tick then at least 24 hours apart when collection and
storage gates permit. Seven verified daily snapshots under
~/.local/state/l3-assurance-canary-v1/permanent-backups. Each new snapshot has
SQLite and audit verification and a SHA256 receipt. Before removing an old
managed snapshot, the installer checks its checksum and the new snapshot's
matching historical audit hash. Manual backups and live audit rows are never
removed. This is local protection only, not off-machine disaster recovery.
Warning at 256 MiB; stop at 1 GiB total SQLite files or <10 GiB free disk.
Full audit checks remain linear in journal size. Long-duration scalability at
these limits is unqualified. No backup on pressure skip.

Migration qualification: first actual systemd tick must report COMPLETE and
create a verified backup, then a new timer-triggered tick must report COMPLETE.
Failures disable the timer, preserve journal/evidence and remove new activation
files. Original scheduler files remain. A safety latch may remain and must not
be cleared without investigating its reason. The installer does not enable
linger, reboot, or modify GitHub. Reboot persistence, long-duration degradation
handling and production readiness are not yet qualified.

Status: ~/.local/state/l3-assurance-canary-v1/permanent-latest.json
Stop: systemctl --user disable --now l3-assurance-canary-v1.timer
Then touch ~/.local/state/l3-assurance-canary-v1/PERMANENT_STOP to block manual ticks.
Do not remove the latch automatically. Inspect status and journal evidence first.

Offline validation: 12 unit tests, plus real Store/SQLite backup integration
against the earlier repository source baseline. No live systemd test in the
build environment. See SELFTEST.txt. The actual Dell installation is pending.
