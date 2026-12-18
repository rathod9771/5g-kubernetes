"""Offline native-to-staging contract. No network, deployment or recovery calls.

Pins are candidates for isolated experiments, not edits to the ready-image policy.
"""
import hashlib
import json
import os
import stat
from pathlib import Path
if __package__:
    from .integration_qualification import ARCHITECTURES, qualify
    from .oai_ue_launch import SOURCE_REVISION, AMD64_MANIFEST, CAPABILITY_SHA256
else:
    from integration_qualification import ARCHITECTURES, qualify
    from oai_ue_launch import SOURCE_REVISION, AMD64_MANIFEST, CAPABILITY_SHA256

OAI_IMAGE = 'oaisoftwarealliance/oai-gnb@sha256:3ed04495f627aa631758ee5d522fe9895a0466402101f57eabc896fdf48f1cc0'
OAI_FILES = {
    'bin/nr-softmodem': (118635968, '14f68cce69e7a29b30de21e7e826556b83e2480a9fa8d3897699191c453b1352'),
    'libparams_libconfig.so': (112648, 'bd8207bf523b7915ad05b815aa86c1428aacb4ac1acfd66b05d409d8707d8542'),
    'libcoding.so': (348072, '1ac957bc9efbf1c82a65db22dcb20ff87b06c9e04a6a3898d485f0e74865711e'),
    'libldpc.so': (10964880, '04ad71db675e5f89f2a8767b5b9d4af4f8e574c8d8ce1fbf6314471949c18c35'),
    'libdfts.so': (3605328, '33dd77b86190ba3bba351db7531843b40f4b064a84ab8d267885d74d12551f6e'),
    'librfsimulator.so': (1291104, '5b60026f5cea6f44c226509ba8aa1a5c37c41e5954c9fa93933dae07179668ca'),
}


def verify_file(path, size, expected):
    """Reject incomplete files and replacement while hashing; never execute bytes."""
    path = Path(path)
    # Reject parent symlinks as well as the leaf; private artifact trees only.
    if any(p.is_symlink() for p in (path, *path.parents)):
        raise ValueError('Symlink artifact path')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_size != size or not 0 < size <= 128*1024**2:
            raise ValueError('Incomplete or oversized native artifact')
        h = hashlib.sha256()
        total = 0
        with os.fdopen(os.dup(fd), 'rb') as stream:
            for chunk in iter(lambda: stream.read(1024*1024), b''):
                total += len(chunk)
                if total > size:
                    raise ValueError('Growing native artifact')
                h.update(chunk)
        after = os.fstat(fd)
        current = path.stat()
        identity = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
        if identity(before) != identity(after) or identity(after) != identity(current) or h.hexdigest() != expected:
            raise ValueError('Native artifact drift or checksum mismatch')
    finally:
        os.close(fd)
    return h.hexdigest()


def verify_oai_runtime(directory):
    return {name: verify_file(Path(directory)/name, size, digest)
            for name, (size, digest) in OAI_FILES.items()}


def plan(architecture):
    if architecture not in ARCHITECTURES:
        raise ValueError('Unvalidated architecture')
    profile, technology = architecture.rsplit('-', 1)
    overlays = {'cran': [], 'cloudran': ['values-cloudran.yaml'],
                'vcran': ['values-vcran.yaml'], 'fran': ['values-fran.yaml']}[profile]
    return {'architecture': architecture, 'chart_root': f'helm/cran-{technology}',
            'architecture_overlays': overlays,
            'du_validation_overlays': ['values-native-validation.yaml'] if technology == 'srsran' else [],
            'candidate_image_override': OAI_IMAGE if technology == 'oai' else None,
            'ready_image_policy_changed': False, 'core_version': '2.7.2',
            'ue': {'source_revision': SOURCE_REVISION, 'manifest': AMD64_MANIFEST,
                   'capability_sha256': CAPABILITY_SHA256,
                   'transport': 'zmq' if technology == 'srsran' else 'rfsim',
                   'network': 'same DU pod namespace for loopback; reviewed private peer for RFSIM'},
            'f1u_udp_port': 2152 if technology == 'srsran' else 38472,
            'ngu_udp_port': 2152,
            'lifecycle': {'stop_order': ['ue', 'du', 'cu', 'core'], 'ue_grace_seconds': 6,
                          'restoration': 'owned DU/UE pair; harness-controlled only',
                          'addressing': 'unique TUN matched to decoded PFCP allocation',
                          'pre_fault': 'bounded complete protocol/decoder barrier'},
            'deployment': qualify(architecture, {}),
            'blockers': ['verified isolated Kubernetes boundary and image availability',
                         'UE capability/Secret injection and shared DU/UE pod lifecycle',
                         'distinct srsRAN F1-U/NG-U bind addresses or separately tested port design',
                         'protocol evidence freshness, identity binding and resource sizing',
                         'effective OSM/Helm writer fence and tested rollback']}


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('architecture', choices=ARCHITECTURES)
    print(json.dumps(plan(parser.parse_args().architecture), indent=2))
