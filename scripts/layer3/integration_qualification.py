"""Offline deployment admission. Never executes deployments or recovery.

Native fixture success cannot establish Kubernetes, OSM or dashboard readiness.
These checks describe gaps; they are not an admission webhook or a writer fence.
"""
import math

ARCHITECTURES = tuple(f'{a}-{technology}' for technology in ('srsran', 'oai')
                      for a in ('cran', 'cloudran', 'vcran', 'fran'))
GATES = ('kubernetes_protocol', 'osm_lifecycle', 'recovery', 'monitoring',
         'dashboard', 'resources', 'writer_fencing', 'rollback')
STATUSES = ('PASS', 'FAIL', 'BLOCKED', 'NOT TESTED', 'NOT APPLICABLE')


def manifest_findings(documents):
    """Inspect rendered objects, without treating probes as protocol evidence."""
    findings = set()
    deployments = [d for d in documents if d.get('kind') == 'Deployment']
    if not deployments:
        return ['NO_DEPLOYMENTS']
    for d in deployments:
        pod = d['spec']['template']['spec']
        containers = pod.get('containers', [])
        names = {c.get('name') for c in containers}
        if 'du' in names and 'ue' not in names:
            findings.add('LOOPBACK_RADIO_REQUIRES_UE_IN_DU_POD')
        if pod.get('hostNetwork'):
            findings.add('HOST_NETWORK_REQUIRES_SEPARATE_REVIEW')
        for c in containers:
            if c.get('securityContext', {}).get('privileged'):
                findings.add('PRIVILEGED_CONTAINER_REQUIRES_ISOLATED_BOUNDARY')
            limits = c.get('resources', {}).get('limits', {})
            if not all(limits.get(k) for k in ('cpu', 'memory')):
                findings.add('INCOMPLETE_PER_CONTAINER_RESOURCE_LIMITS')
            if not c.get('readinessProbe'):
                findings.add('NO_CONTAINER_READINESS_PROBE')
            if not c.get('livenessProbe'):
                findings.add('NO_CONTAINER_LIVENESS_PROBE')
    return sorted(findings)


def qualify(architecture, receipts):
    """Require independently scoped gate results; never promote missing gates."""
    if architecture not in ARCHITECTURES:
        raise ValueError('Unknown architecture')
    gates = {}
    for gate in GATES:
        receipt = receipts.get(gate)
        if receipt is None:
            gates[gate] = 'NOT TESTED'
            continue
        status = receipt.get('status')
        if status not in STATUSES:
            raise ValueError('Invalid result')
        if receipt.get('architecture') != architecture:
            raise ValueError('Cross-architecture receipt')
        if status == 'PASS':
            if not receipt.get('evidence_sha256') or len(receipt['evidence_sha256']) != 64 or any(
                    x not in '0123456789abcdef' for x in receipt['evidence_sha256']):
                raise ValueError('PASS requires evidence identity')
            if receipt.get('scope') != gate or receipt.get('executed') is not True:
                raise ValueError('PASS requires actual gate execution')
        gates[gate] = status
    # All mandatory gates apply independently to each native-validated architecture.
    return {'architecture': architecture, 'gates': gates,
            'decision': 'GO' if all(v == 'PASS' for v in gates.values()) else 'NO-GO',
            'deployment_authorized': False}


def observed_rate(successes, attempts, *, age, max_age):
    """Only complete, fresh procedure outcomes form a rate; absence is UNKNOWN."""
    if any(type(x) not in (int, float) or not math.isfinite(x) for x in (age, max_age)):
        raise ValueError('Invalid freshness')
    if age < 0 or max_age <= 0:
        raise ValueError('Invalid freshness')
    if type(successes) is not int or type(attempts) is not int or not 0 <= successes <= attempts:
        raise ValueError('Invalid procedure counts')
    if age > max_age or attempts == 0:
        return None
    return successes / attempts
