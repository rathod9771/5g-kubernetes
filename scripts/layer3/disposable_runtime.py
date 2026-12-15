"""Reusable bounded helpers from the validated private API experiment.

No launcher, signals, networking or recovery. Use only already authorized,
sanitized diagnostic streams; keyword filtering is not a subscriber-log parser.
"""
import collections
import subprocess
import threading
import time

class SafeLogs:
    def __init__(self,stream,limit=1000):
        if type(limit) is not int or not 1<=limit<=1000:raise ValueError('Log bound')
        self.lines=collections.deque(maxlen=limit);self.dropped=0;self.stream=stream;self.failed=False
        self.thread=threading.Thread(target=self._run,daemon=True);self.thread.start()
    def _run(self):
        pending=b'';discard=False
        try:
            while True:
                chunk=self.stream.read1(8192)
                if not chunk:break
                parts=chunk.split(b'\n')
                for i,part in enumerate(parts):
                    if not discard:
                        pending+=part
                        if len(pending)>65536:pending=b'';discard=True;self.dropped+=1
                    if i<len(parts)-1:
                        if not discard:
                            s=pending.decode(errors='replace')
                            if not any(x in s.lower() for x in ('token','password','private key','secret','kubeconfig')):
                                if len(self.lines)==self.lines.maxlen:self.dropped+=1
                                self.lines.append(s[:1000])
                        pending=b'';discard=False
        except Exception:self.failed=True
    def finish(self):
        self.thread.join(timeout=2)
        if self.thread.is_alive():raise RuntimeError('LOG_DRAIN_INCOMPLETE')
        if self.failed:raise RuntimeError('LOG_READER_FAILED')
        return list(self.lines)


def wait_ready(probe,alive,timeout,*,clock=time.monotonic,pause=time.sleep):
    if type(timeout) not in (int,float) or not 0<timeout<=90:raise ValueError('Readiness bound')
    deadline=clock()+timeout
    while clock()<deadline:
        if not alive():return False
        try:
            if probe():return True
        except subprocess.TimeoutExpired:pass
        pause(.2)
    return False


def f1_qualification_budget(*, baseline, establish, sample_interval, evaluation_interval,
                            restore, cleanup):
    """Calculate a dedicated F1 trial bound from reviewed, measured phase maxima.

    The outer emergency watchdog must be independent of the in-process deadline.
    This calculation does not activate either watchdog or authorize a trial.
    """
    import math
    from scripts.assurance.catalog import load_catalog

    phases = (baseline, establish, sample_interval, evaluation_interval, restore, cleanup)
    if any(type(value) not in (int, float) or not math.isfinite(value) or value <= 0
           for value in phases):
        raise ValueError('F1 phase bounds must be positive finite durations')
    policy = load_catalog()['F1AssociationLost']
    # Native application and transport observations have a ten-second freshness
    # window, which is stricter than the policy event age and gap limits.
    scheduling = sample_interval + evaluation_interval
    if scheduling >= min(10, policy['max_age'], policy['max_gap']):
        raise ValueError('F1 sampling and evaluation exceed the freshness budget')
    # Each persistence interval needs an initial observation and an observation
    # at or beyond its end. Both can incur a scheduling delay.
    firing = policy['persistence'] + 2 * scheduling
    clearance = policy['clear_persistence'] + 2 * scheduling
    trial = math.ceil(baseline + establish + firing + restore + clearance)
    return {'firing_seconds': firing, 'clearance_seconds': clearance,
            'trial_deadline_seconds': trial,
            'emergency_watchdog_seconds': trial + math.ceil(cleanup),
            'cleanup_reserve_seconds': math.ceil(cleanup)}


def private_target_budget(*, startup, healthy, scrape, evaluation, firing_delivery,
                          restore, resolved_delivery, recovery_poll, evidence, cleanup,
                          emergency, policy="PrometheusTargetDown"):
    """Bound the private target experiment using verified phase maxima.

    The phases begin with a healthy target and end with journal clearance.
    The independent watchdog reserves additional time for systemd cleanup.
    """
    import math
    from scripts.assurance.catalog import load_catalog

    limits = (startup, healthy, scrape, evaluation, firing_delivery, restore,
              resolved_delivery, recovery_poll, evidence, cleanup, emergency)
    if any(type(value) not in (int, float) or not math.isfinite(value) or value <= 0
           for value in limits):
        raise ValueError('Expected positive finite private trial phase bounds')
    if scrape + recovery_poll >= 4:
        raise ValueError('Sampling bound does not fit the four-second freshness contract')
    if policy not in ('PrometheusTargetDown', 'PrometheusScrapeFailed'):
        raise ValueError('Unsupported private monitoring budget policy')
    clear = load_catalog()[policy]['clear_persistence']
    phases = {
        'healthy': math.ceil(startup + healthy + scrape + evaluation),
        'firing': math.ceil(scrape + 2 * evaluation + 300 + firing_delivery),
        'restoration': math.ceil(restore + scrape + 2 * evaluation + 120 + resolved_delivery),
        'clearance': math.ceil(clear + scrape + 2 * recovery_poll),
        'evidence_and_cleanup': math.ceil(evidence + cleanup),
    }
    deadline = sum(phases.values())
    return {'phases': phases, 'deadline_seconds': deadline,
            'emergency_deadline_seconds': deadline + math.ceil(emergency)}


# Current validated healthy baseline envelope. The systemd supervisor owns the
# entire cgroup independently of the Python runner and its subprocess groups.
NATIVE_BASELINE_CAPTURE_SECONDS = 46
NATIVE_BASELINE_RUNNER_SECONDS = 50
NATIVE_BASELINE_ENDPOINT_SECONDS = 55
NATIVE_BASELINE_SUPERVISOR_SECONDS = 64
NATIVE_BASELINE_STOP_SECONDS = 3
NATIVE_BASELINE_CALLER_SECONDS = 72


def upf_lifecycle_budget(*, startup, prepare, sample_interval, firing_delivery,
                         restore, export, cleanup, emergency):
    """Calculate a candidate envelope. It does not grant runtime admission."""
    import math
    from scripts.assurance.catalog import load_catalog

    allocations = (startup, prepare, sample_interval, firing_delivery, restore,
                   export, cleanup, emergency)
    if any(type(value) not in (int, float) or not math.isfinite(value) or value <= 0
           for value in allocations):
        raise ValueError("Expected positive finite UPF trial allocations")
    policy = load_catalog()["UPFUserPlaneDegraded"]
    if sample_interval >= min(policy["max_gap"], policy["max_age"], 10):
        raise ValueError("Sampling must fit native owner freshness and Layer 3 limits")
    firing = policy["persistence"] + 2 * sample_interval
    clearance = policy["clear_persistence"] + 2 * sample_interval
    active = math.ceil(startup + prepare + firing + firing_delivery + restore + clearance)
    shutdown = active + math.ceil(export) + math.ceil(cleanup)
    return {
        "firing_budget_seconds": firing,
        "clearance_budget_seconds": clearance,
        "capture_and_endpoint_minimum_seconds": active,
        "runner_deadline_seconds": shutdown,
        "supervisor_runtime_seconds": shutdown + math.ceil(emergency),
        "caller_timeout_seconds": shutdown + math.ceil(emergency) + NATIVE_BASELINE_STOP_SECONDS + 5,
    }

def reviewed_upf_runtime_plan():
    """The executable's non-authorizing audit of the proposed UPF envelope."""
    return upf_lifecycle_budget(startup=25, prepare=5, sample_interval=3,
                                firing_delivery=5, restore=5, export=12,
                                cleanup=10, emergency=14)


NATIVE_ROLLING_PHASES = tuple(f"r{i:02d}" for i in range(48))
# The alarm mode adds a second persistence window with a faster healthy cadence.
# Keep its inventory separate from the unchanged extended-owner qualification.
NATIVE_ALARM_PHASES = tuple(f"r{i:02d}" for i in range(128))
NATIVE_ROLLING_TAPS = ("n3", "n6-upf", "n6-dn")
NATIVE_ROLLING_FILES = tuple(f"native-{tap}-window-{phase}.pcapng"
                             for phase in NATIVE_ALARM_PHASES for tap in NATIVE_ROLLING_TAPS)


def measured_upf_alarm_plan():
    """Bound the short measured overhead plus both rolling alarm windows."""
    return upf_lifecycle_budget(startup=30, prepare=1, sample_interval=6,
                                firing_delivery=5, restore=4, export=12,
                                cleanup=10, emergency=14)
