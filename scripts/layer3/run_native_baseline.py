"""Run the native healthy checkpoint from an already staged disposable fixture."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys

from scripts.layer3.disposable_runtime import (
    NATIVE_BASELINE_CALLER_SECONDS, NATIVE_BASELINE_STOP_SECONDS, NATIVE_BASELINE_SUPERVISOR_SECONDS,
    NATIVE_ROLLING_FILES, measured_upf_alarm_plan, reviewed_upf_runtime_plan,
)
from scripts.layer3.native_capture_health import capture_health
from scripts.layer3.native_overlap_evidence import CAPTURE_FILES as NATIVE_OVERLAP_FILES
from scripts.layer3.native_fixture import synthetic_profiles
from scripts.layer3.native_packet_export import CAPTURES, correlate_echoes, export_packets

UPF_SHA256 = "29cceea6c38ccd7faed5eab2b8e4d014209bfaa39c1c27e54e0553540cdcacbe"
OWNER_BINARIES = ("AMF", "SMF", "CU", "DU", "UE")
RUNTIME_FILES = (*CAPTURES, *NATIVE_OVERLAP_FILES, *NATIVE_ROLLING_FILES, "result.json", "upf-net.READY", "upf-namespace.READY",
                 "healthy-admission.json", "interfaces-phase-0.json", "user-plane-interfaces.json")


def private_directory(path):
    info = path.stat()
    if not path.is_absolute() or path.is_symlink() or not path.is_dir():
        raise ValueError("Expected an absolute private directory")
    if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError("Private directory must be owned by the operator and mode 0700")


def verify(path, expected):
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    if digest != expected:
        raise ValueError(f"Artifact digest mismatch: {path.name}")
    return digest


def execute(fixture, evidence, artifact_digests, *, nas_qualification=False, extended_qualification=False, short_impairment=False, upf_admission_qualification=False, full_upf_lifecycle=False):
    profile = reviewed_upf_runtime_plan() if extended_qualification or short_impairment or upf_admission_qualification else None
    if full_upf_lifecycle:
        profile = measured_upf_alarm_plan()
    supervisor_seconds = profile["supervisor_runtime_seconds"] if profile else NATIVE_BASELINE_SUPERVISOR_SECONDS
    caller_seconds = profile["caller_timeout_seconds"] if profile else NATIVE_BASELINE_CALLER_SECONDS
    private_directory(fixture)
    # A disposable fixture is single-use, including after an interrupted launcher.
    marker = fixture / ".native-baseline-owner"
    fd = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    os.close(fd)
    trial = fixture / "dell-restoration"
    private_directory(trial)
    if any((trial / name).exists() or (trial / name).is_symlink() for name in RUNTIME_FILES):
        raise ValueError("Fixture already contains experiment output")
    if evidence.resolve().is_relative_to(fixture.resolve()):
        raise ValueError("Evidence directory must be outside the disposable fixture")
    private_directory(trial / "mongo-data")
    if any((trial / "mongo-data").iterdir()):
        raise ValueError("Expected an empty private database mount point")
    evidence.mkdir(mode=0o700)
    runner = Path(__file__).with_name("native_baseline_runner.py")
    unit = f"dell-native-baseline-{secrets.token_hex(8)}.service"
    try:
        env = {
            "PYTHONPATH": str(runner.parents[2]),
            "L3_NATIVE_BASELINE_UNIT": unit,
            "L3_NATIVE_FIXTURE": str(fixture),
            "L3_HOST_NETNS": os.readlink("/proc/self/ns/net"),
            "L3_HOST_MNTNS": os.readlink("/proc/self/ns/mnt"),
        }
        for role in OWNER_BINARIES:
            name = f"L3_EXPERIMENTAL_{role}"
            path = Path(os.environ[name]).resolve(strict=True)
            verify(path, artifact_digests[role])
            env[name] = str(path)
        if profile:
            (evidence / "runtime-profile.json").write_text(json.dumps(profile, indent=2) + "\n")
        if nas_qualification:
            env["L3_NATIVE_NAS_QUALIFICATION"] = "1"
        env["L3_EXPERIMENTAL_CORE_LIBS"] = os.environ.get("L3_EXPERIMENTAL_CORE_LIBS", "")
        verify(fixture / "core-runtime/opt/open5gs/bin/open5gs-upfd", UPF_SHA256)
        with synthetic_profiles(fixture):
            subprocess.run([sys.executable, "-B", str(runner), "--fixture-check"],
                           env={**os.environ, **env}, check=True, timeout=5)
            subprocess.run(
                ["systemd-run", "--user", "--quiet", "--wait", "--pipe", "--unit=" + unit,
                 "-p", "KillMode=control-group", "-p", f"RuntimeMaxSec={supervisor_seconds}s",
                 "-p", f"TimeoutStopSec={NATIVE_BASELINE_STOP_SECONDS}s", "-p", "MemoryMax=3G", "-p", "CPUQuota=200%",
                 "-p", "TasksMax=192", *[f"--setenv={key}={value}" for key, value in env.items()],
                 "/usr/bin/rootlesskit", "--net=none", "--port-driver=none", "/usr/bin/unshare",
                 "--mount", sys.executable, "-B", str(runner),
                 "--full-upf-lifecycle" if full_upf_lifecycle else
                 "--qualify-upf-admission" if upf_admission_qualification else
                 "--short-upf-impairment" if short_impairment else
                 "--extended-owner-qualification" if profile else "--baseline-only"],
                check=True, timeout=caller_seconds,
            )
        result = json.loads((trial / "result.json").read_text())
        summary = {key: result[key] for key in ("reason", "wall_seconds", "process_exits")}
        summary["unit"] = unit
        if profile:
            summary["last_process_cpu"] = result.get("last_process_cpu", {})
        summary["pdu_session_ids"] = sorted({
            row["ngap.pDUSessionID"] for row in result["decoded_protocol_metadata"]
            if row.get("ngap.pDUSessionID")
        })
        first_phase = result.get("first_phase") or {}
        for key in ("periodic_nas", "retained_owner"):
            probe_window = first_phase.get("probe_window", {})
            if key in probe_window:
                summary[key] = probe_window[key]
        if "full_upf_lifecycle" in first_phase:
            (evidence / "full-upf-lifecycle.json").write_text(
                json.dumps(first_phase["full_upf_lifecycle"], indent=2) + "\n")
        if "short_upf_impairment" in first_phase:
            (evidence / "short-upf-impairment.json").write_text(
                json.dumps(first_phase["short_upf_impairment"], indent=2) + "\n")
        if "rolling_qualification" in first_phase:
            (evidence / "rolling-owner-qualification.json").write_text(
                json.dumps(first_phase["rolling_qualification"], indent=2) + "\n")
        if "overlap_capture_health" in first_phase:
            summary["overlap_capture_health"] = first_phase["overlap_capture_health"]
        (evidence / "baseline.json").write_text(json.dumps(summary, indent=2) + "\n")
        if result["reason"] != "BASELINE_CHECKPOINT_COMPLETE":
            raise RuntimeError(f"Native baseline checkpoint failed: {result['reason']}")
        export_packets(trial, evidence)
        captures = {Path(name).stem: json.loads(
            (evidence / f"{Path(name).stem}.json").read_text()) for name in CAPTURES}
        interfaces = json.loads((trial / "user-plane-interfaces.json").read_text())
        packets = correlate_echoes(captures, ue_ip=interfaces["expected_ue_address"],
                                   endpoint_ip="192.0.2.2", ran_n3="10.77.0.1", upf_n3="10.77.0.2")
        (evidence / "correlated-packets.json").write_text(json.dumps(packets, indent=2) + "\n")
        window = result["first_phase"]["probe_window"]
        overlap = window["live_evaluation"]["native_overlap"]
        if overlap["decision"] != "HEALTHY":
            raise ValueError("Native overlap evaluation was not healthy")
        with (evidence / "native-overlap-health.json").open("x") as stream:
            json.dump(overlap, stream, indent=2)
            stream.write("\n")
        capture_checks = {
            name: capture_health(trial / name, result["process_exits"][
                "n4-capture" if name == "native-n4.pcapng" else Path(name).stem])
            for name in CAPTURES
        }
        latest_packet = max(float(at) for packet in packets for at in packet["timestamps"].values())
        if (window["ue_ip"] != interfaces["expected_ue_address"]
                or not 0 <= window["observed_at"] - latest_packet <= 4):
            raise ValueError("Probe window no longer matches fresh session ownership")
        (evidence / "healthy-detector-window.json").write_text(json.dumps({
            "decision": "HEALTHY", "owner_window": window, "capture_health": capture_checks,
            "matched_packets": len(packets), "last_packet_at": latest_packet,
        }, indent=2) + "\n")
    except Exception as error:
        (evidence / "incomplete.txt").write_text(type(error).__name__ + "\n")
        (evidence / "detector-unknown.json").write_text(json.dumps({
            "decision": "UNKNOWN", "error_type": type(error).__name__,
        }) + "\n")
        raise
    finally:
        stopped = subprocess.run(["systemctl", "--user", "stop", unit],
                                 capture_output=True, timeout=8)
        state = subprocess.run(
            ["systemctl", "--user", "show", unit, "-p", "LoadState", "-p", "ActiveState",
             "-p", "ControlGroup"], capture_output=True, text=True, timeout=8)
        properties = dict(line.split("=", 1) for line in state.stdout.splitlines() if "=" in line)
        gone = (properties.get("LoadState") == "not-found"
                and properties.get("ActiveState") == "inactive"
                and not properties.get("ControlGroup"))
        cleanup_verified = stopped.returncode == 0 or gone
        (evidence / "supervisor-cleanup.json").write_text(json.dumps({
            "unit": unit, "stop_exit": stopped.returncode, "properties": properties,
            "verified": cleanup_verified,
        }, indent=2) + "\n")
        if cleanup_verified:
            for name in RUNTIME_FILES:
                (trial / name).unlink(missing_ok=True)
        elif any((trial / name).exists() for name in RUNTIME_FILES):
            (evidence / "cleanup-incomplete.txt").write_text("Unable to verify systemd stop\n")
        with (evidence / "SHA256SUMS").open("x") as manifest:
            for path in sorted(evidence.iterdir()):
                if path.name != "SHA256SUMS":
                    manifest.write(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n")


def main():
    if sys.argv[1:] == ["--upf-runtime-plan"]:
        print(json.dumps({"activated": False, "proposed": reviewed_upf_runtime_plan()}, indent=2))
        return
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixture", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--artifact-digests", type=Path, required=True)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--nas-qualification", action="store_true")
    modes.add_argument("--extended-owner-qualification", action="store_true")
    modes.add_argument("--short-upf-impairment", action="store_true")
    modes.add_argument("--qualify-upf-admission", action="store_true")
    modes.add_argument("--full-upf-lifecycle", action="store_true")
    args = parser.parse_args()
    digests = json.loads(args.artifact_digests.read_text())
    if set(digests) != set(OWNER_BINARIES) or any(
        not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value)
        for value in digests.values()
    ):
        parser.error("Expected a SHA-256 digest for each owner binary")
    execute(args.fixture, args.evidence, digests, nas_qualification=args.nas_qualification,
            extended_qualification=args.extended_owner_qualification, short_impairment=args.short_upf_impairment,
            upf_admission_qualification=args.qualify_upf_admission, full_upf_lifecycle=args.full_upf_lifecycle)


if __name__ == "__main__":
    main()
