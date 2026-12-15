"""One pressure-gated observe-only activation, using the existing finite collector."""
# L3_R29_SCHEDULED_GOVERNANCE_STRICT_V1
import argparse
import json
import os
from pathlib import Path
import resource
import shutil
import sys
import tempfile
import time
import uuid

from .locking import exclusive
from .periodic import Trial
from .store import Store

ROOT = Path(__file__).resolve().parents[2]

def pressure_reason(proc=Path('/proc')):
    """I/O contention is advisory; missing measurements and real limits fail closed."""
    values = {}
    for kind in ('cpu', 'memory', 'io'):
        for line in (proc/'pressure'/kind).read_text().splitlines():
            fields = line.split()
            values[kind+'_'+fields[0]] = float(dict(x.split('=') for x in fields[1:])['avg60'])
    available = next(int(line.split()[1])*1024 for line in
                     (proc/'meminfo').read_text().splitlines() if line.startswith('MemAvailable:'))
    values['available_bytes'] = available
    values['load_average'] = [float(v) for v in (proc/'loadavg').read_text().split()[:3]]
    limits = {'cpu_some': 50, 'memory_some': 2}
    if any(not 0 <= values[key] <= 100 for key in (*limits, 'io_some', 'io_full')):
        raise ValueError('Invalid pressure evidence')
    values['warnings'] = ['ELEVATED_IO_PRESSURE'] if values['io_some'] > 20 or values['io_full'] > 10 else []
    reason = 'MEMORY_HEADROOM' if available < 2*1024**3 else next(
        (key.upper() for key, limit in limits.items() if values[key] > limit), None)
    return reason, values


def private_json(path, value):
    fd, name = tempfile.mkstemp(dir=path.parent, prefix='.status-')
    try:
        with os.fdopen(fd, 'w') as stream:
            json.dump(value, stream, indent=2, allow_nan=False)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
    finally:
        if os.path.exists(name): os.unlink(name)


def activate(cfg, endpoint, *, check=pressure_reason, trial=Trial):
    root = ROOT
    runtime = root/'.runtime'
    if Path(cfg['REPO_ROOT']) != root or Path(cfg['RUNTIME_DIR']) != runtime:
        raise ValueError('Scheduled source/journal binding mismatch')
    journal = runtime/'assurance.sqlite'
    if journal.is_symlink() or not journal.is_file():
        raise ValueError('Existing nonsymlink journal required')
    with exclusive(runtime/'.l3-scheduled.lock'):
        evidence = runtime/'scheduled-observe'
        evidence.mkdir(mode=0o700, exist_ok=True)
        info = evidence.lstat()
        if evidence.is_symlink() or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError('Private scheduled evidence directory required')
        started = time.monotonic()
        status = {'at': time.time(), 'mode': 'OBSERVE_ONLY', 'executor': 'DISABLED',
                  'status': 'FAILED', 'reason': 'ADMISSION_OR_COLLECTION_FAILED'}
        try:
            reason, values = check()
            status['resources'] = values
            disk = shutil.disk_usage(runtime)
            values['disk_free_bytes'] = disk.free
            if disk.free < 1024**3:
                raise ValueError('Insufficient journal disk headroom')
            if reason:
                status.update(status='SKIPPED_PRESSURE', reason=reason)
                return status
            store = Store(runtime/'assurance.sqlite')
            with store.read() as db:
                control = store.get(db, 'control', 'governance', {})
                if (not isinstance(control, dict) or control.get('mode') != 'OBSERVE_ONLY'
                        or control.get('emergency_stop') is not False):
                    raise ValueError('Observe-only governance required')
                if db.execute('PRAGMA quick_check').fetchone()[0] != 'ok':
                    raise ValueError('Journal integrity failed')
            if not store.verify_audit(): raise ValueError('Audit integrity failed')
            run = evidence/('run-'+str(uuid.uuid4()))
            result = trial(runtime, run, endpoint, interval=60,
                           duration=75, max_cycles=1, stop_on_source_error=True).run()
            cycles = result['cycles']
            good = len(cycles) == 1 and cycles[0]['status'] == 'LIVE' and store.verify_audit()
            status.update(status='SUCCESS' if good else 'FAILED', reason=result['reason'],
                          run=run.name, cycles=cycles)
            # Only this scheduler's new evidence is eligible for retention pruning.
            runs = sorted((p for p in evidence.glob('run-*') if p.is_dir() and not p.is_symlink()),
                          key=lambda p: p.stat().st_mtime, reverse=True)
            for old in runs[20:]:
                files = list(old.iterdir())
                if len(files) == 1 and files[0].name == 'result.json' and not files[0].is_symlink():
                    files[0].unlink(); old.rmdir()
            return status
        finally:
            status['wall_seconds'] = time.monotonic()-started
            private_json(evidence/'latest.json', status)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--alertmanager-url', required=True)
    args = parser.parse_args()
    from runtime_config import load_config
    resource.setrlimit(resource.RLIMIT_CPU, (30, 30))
    result = activate(load_config(require=('kubernetes', 'osm')), args.alertmanager_url)
    print(json.dumps({k: result[k] for k in ('status', 'reason', 'wall_seconds')}))
    return 0 if result['status'] in ('SUCCESS', 'SKIPPED_PRESSURE') else 1


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except Exception as error:
        # Do not copy adapter/configuration messages or credentials to journald.
        print('Scheduled observation failed: '+type(error).__name__, file=sys.stderr)
        raise SystemExit(1)
