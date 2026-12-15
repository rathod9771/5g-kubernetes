"""Six 5G control-plane fault diagnoses and a fixture-only autonomous recovery trial.

No cluster, network, shell, OSM, or production executor imports. This executable
accepts bounded structured observations; it cannot authenticate their provenance.
It NEVER equates diagnosis or synthetic recovery to a live/native validation.

    python3 -B -m scripts.assurance.research_faults --demo
    python3 -B -m scripts.assurance.research_faults --input evidence.json

Schema: {"schema_version":1, "observations": {
  "du_ready":{"value":false,"source":"kubernetes","at":2000000000},
  "f1_connected":{"value":false,"source":"sctp","at":2000000000}}}
Only allowlisted, non-identifying signals are processed; all others are ignored.
"""
from __future__ import annotations

import argparse
import json
import math
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# Explicit observation names keep subscriber IDs, raw logs and credentials out.
BOOLEAN_SIGNALS = frozenset({
    'ue_registration_attempt', 'ue_registration_complete', 'nas_reject',
    'ue_registration_timeout', 'rrc_connected', 'amf_nas_request_received',
    'ausf_auth_failure', 'udm_subscription_failure',
    'du_ready', 'cu_ready', 'amf_ready', 'node_ready',
    'du_config_failure', 'cu_config_failure', 'amf_config_failure',
    'du_oom_killed', 'cu_oom_killed', 'amf_oom_killed',
    'f1_connected', 'f1_setup_success', 'f1_setup_failure',
    'ngap_connected', 'ng_setup_success', 'ng_setup_failure',
    'amf_service_reachable', 'f1_path_reachable', 'ngap_path_reachable',
    'ng_setup_identity_mismatch', 'f1_setup_identity_mismatch',
    'registration_failure_counter_incremented',
    'monitoring_fresh', 'core_healthy', 'ownership_verified',
})
SOURCE_TYPES = frozenset({
    'kubernetes', 'sctp', 'nas', 'ngap', 'f1ap', 'rrc',
    'prometheus', 'ausf', 'udm', 'amf', 'host', 'fixture',
})
ALARM_NAMES = {
    'ue_registration_failure':'UERegistrationFailureRateHigh',
    'du_failure':'DUUnavailable',
    'cu_failure':'CUUnavailable',
    'f1_failure':'F1AssociationLost',
    'ngap_loss':'NGAPAssociationLost',
    'amf_unavailable':'AMFUnavailable',
}
RECOVERY_ACTIONS = {
    'du_failure':'restart_disposable_du',
    'cu_failure':'restart_disposable_cu',
}
MAX_JSON_BYTES = 65536
MAX_AGE = 120


class EvidenceError(ValueError):
    """Invalid or unsafe structured evidence."""


@dataclass(frozen=True)
class Sample:
    value: bool
    source: str
    at: float


def _timestamp(value: Any) -> float:
    if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
        raise EvidenceError('Observation timestamp must be a finite nonnegative number')
    return float(value)


def parse_observations(bundle: dict, *, now: float, max_age: float = MAX_AGE) -> dict[str, Sample]:
    """Only fresh, explicitly sourced booleans qualify; unknown is never False."""
    if not isinstance(bundle, dict) or bundle.get('schema_version') != 1:
        raise EvidenceError('Expected schema_version=1 evidence bundle')
    raw = bundle.get('observations')
    if not isinstance(raw, dict) or len(raw) > 128:
        raise EvidenceError('Expected bounded observations object')
    if not 0 < max_age <= 300:
        raise EvidenceError('Invalid freshness bound')
    result: dict[str, Sample] = {}
    for key, entry in raw.items():
        if key not in BOOLEAN_SIGNALS:
            continue  # Never echo unknown keys or store subscriber-identifying material.
        if not isinstance(entry, dict) or type(entry.get('value')) is not bool:
            continue
        source = entry.get('source')
        if source not in SOURCE_TYPES:
            continue
        at = _timestamp(entry.get('at'))
        if at > now + 5 or now - at > max_age:
            continue
        result[key] = Sample(entry['value'], source, at)
    return result


def _is(s: dict[str, Sample], key: str, value: bool) -> bool:
    return key in s and s[key].value is value


def _sources(s: dict[str, Sample], keys: tuple[str, ...]) -> list[str]:
    return sorted({s[key].source for key in keys if key in s})


def _choose_cause(s: dict[str, Sample], scenario: str) -> tuple[str, str, tuple[str, ...]]:
    """Prioritized DIFFERENTIAL hypothesis, not a proven root cause.

    The tuple is a bounded reason code, a human-readable investigation path,
    and the exact named observations supporting that candidate.
    """
    if scenario == 'ue_registration_failure':
        if _is(s,'rrc_connected',False):
            return ('RRC_BEFORE_NAS', 'Verify RRC Setup/Reject and cell access before NAS.', ('rrc_connected',))
        if _is(s,'amf_ready',False):
            return ('AMF_UNAVAILABLE_UPSTREAM', 'Verify AMF readiness before UE-side diagnosis.', ('amf_ready',))
        if _is(s,'ngap_connected',False):
            return ('NGAP_UPSTREAM', 'Verify CU-to-AMF SCTP and NG Setup; NAS may not reach AMF.', ('ngap_connected',))
        if _is(s,'ausf_auth_failure',True):
            return ('AUSF_AUTHENTICATION', 'Investigate AUSF challenge/response without recording subscriber secrets.', ('ausf_auth_failure',))
        if _is(s,'udm_subscription_failure',True):
            return ('UDM_SUBSCRIPTION', 'Check UDM/UDR subscription access and authentication data.', ('udm_subscription_failure',))
        if _is(s,'nas_reject',True):
            return ('NAS_REJECTION', 'Correlate a sanitized NAS reject cause and AMF transaction; not necessarily a UE defect.', ('nas_reject',))
        if _is(s,'amf_nas_request_received',False):
            return ('NAS_NOT_DELIVERED', 'Inspect RRC/NGAP Initial UE Message transport to AMF.', ('amf_nas_request_received',))
        return ('UNDETERMINED', 'Need sanitized NAS, RRC, NGAP and AMF evidence to isolate cause.', ())
    if scenario == 'du_failure':
        if _is(s,'node_ready',False):
            return ('NODE_UNAVAILABLE', 'Check host/Kubernetes node before restarting DU.', ('node_ready',))
        if _is(s,'du_oom_killed',True):
            return ('DU_OOM', 'Inspect isolated DU memory limit, kernel OOM and restart history.', ('du_oom_killed',))
        if _is(s,'du_config_failure',True):
            return ('DU_CONFIG', 'Review DU configuration and F1 endpoint parameters.', ('du_config_failure',))
        return ('DU_WORKLOAD_UNREADY', 'Check DU pod readiness, process exit and F1 transport.', ('du_ready','f1_connected'))
    if scenario == 'cu_failure':
        if _is(s,'node_ready',False):
            return ('NODE_UNAVAILABLE', 'Check host/Kubernetes node before restarting CU.', ('node_ready',))
        if _is(s,'cu_oom_killed',True):
            return ('CU_OOM', 'Inspect isolated CU memory, kernel OOM and restart history.', ('cu_oom_killed',))
        if _is(s,'cu_config_failure',True):
            return ('CU_CONFIG', 'Review CU F1 and NGAP configuration before recovery.', ('cu_config_failure',))
        return ('CU_WORKLOAD_UNREADY', 'Check CU readiness, F1 and NGAP transport.', ('cu_ready','f1_connected','ngap_connected'))
    if scenario == 'f1_failure':
        if _is(s,'du_ready',False):
            return ('DU_UPSTREAM', 'DU is unavailable; do not misclassify as independent F1 path failure.', ('du_ready',))
        if _is(s,'cu_ready',False):
            return ('CU_UPSTREAM', 'CU is unavailable; do not misclassify as independent F1 path failure.', ('cu_ready',))
        if _is(s,'f1_path_reachable',False):
            return ('F1_TRANSPORT_PATH', 'Inspect CU–DU SCTP routing, port and connectivity.', ('f1_path_reachable',))
        if _is(s,'f1_setup_failure',True):
            return ('F1_SETUP_REJECTED', 'Correlate F1AP Setup Failure, cell and DU identity.', ('f1_setup_failure',))
        if _is(s,'f1_setup_identity_mismatch',True):
            return ('F1_IDENTITY_MISMATCH', 'Inspect F1AP peer configuration and cell identity.', ('f1_setup_identity_mismatch',))
        return ('UNDETERMINED', 'Need SCTP and current F1AP Setup state to isolate transport vs signaling.', ())
    if scenario == 'ngap_loss':
        if _is(s,'amf_ready',False):
            return ('AMF_UPSTREAM', 'AMF unavailable; do not misclassify as independent NGAP loss.', ('amf_ready',))
        if _is(s,'cu_ready',False):
            return ('CU_UPSTREAM', 'CU unavailable; check CU before NGAP path.', ('cu_ready',))
        if _is(s,'ngap_path_reachable',False):
            return ('NGAP_TRANSPORT_PATH', 'Inspect CU–AMF SCTP, network policy and endpoints.', ('ngap_path_reachable',))
        if _is(s,'ng_setup_identity_mismatch',True):
            return ('NG_SETUP_IDENTITY', 'Verify PLMN/TAC/TAI/S-NSSAI and NG Setup rejection evidence.', ('ng_setup_identity_mismatch',))
        if _is(s,'ng_setup_failure',True):
            return ('NG_SETUP_REJECTED', 'Inspect NGAP Setup Failure details and AMF supported TAs.', ('ng_setup_failure',))
        return ('UNDETERMINED', 'Need NGAP setup messages and SCTP evidence.', ())
    if scenario == 'amf_unavailable':
        if _is(s,'node_ready',False):
            return ('NODE_UNAVAILABLE', 'Check node health; core restart is prohibited.', ('node_ready',))
        if _is(s,'amf_oom_killed',True):
            return ('AMF_OOM', 'Inspect AMF pod OOM and memory pressure; no automatic core restart.', ('amf_oom_killed',))
        if _is(s,'amf_config_failure',True):
            return ('AMF_CONFIG', 'Inspect AMF configuration and SBI dependencies.', ('amf_config_failure',))
        return ('AMF_READINESS', 'Check AMF readiness and service endpoint reachability.', ('amf_ready','amf_service_reachable'))
    raise EvidenceError('Unknown scenario')


def evaluate(bundle: dict, *, now: float) -> dict:
    """Evaluate all six together; unknown and stale evidence never count as healthy."""
    s = parse_observations(bundle, now=now)
    checks: dict[str, tuple[bool, tuple[str, ...]]] = {
        'ue_registration_failure':(
            _is(s,'ue_registration_attempt',True) and _is(s,'ue_registration_complete',False)
            and any((_is(s,'nas_reject',True), _is(s,'ue_registration_timeout',True),
                     _is(s,'registration_failure_counter_incremented',True))),
            ('ue_registration_attempt','ue_registration_complete')),
        'du_failure':(
            _is(s,'du_ready',False) and _is(s,'f1_connected',False),
            ('du_ready','f1_connected')),
        'cu_failure':(
            _is(s,'cu_ready',False) and _is(s,'f1_connected',False)
            and _is(s,'ngap_connected',False),
            ('cu_ready','f1_connected','ngap_connected')),
        'f1_failure':(
            _is(s,'f1_connected',False),
            ('f1_connected','du_ready','cu_ready','f1_setup_failure')),
        'ngap_loss':(
            _is(s,'ngap_connected',False),
            ('ngap_connected','amf_ready','cu_ready','ng_setup_failure')),
        'amf_unavailable':(
            _is(s,'amf_ready',False) and _is(s,'amf_service_reachable',False),
            ('amf_ready','amf_service_reachable')),
    }
    out = []
    upstream = {
        'f1_failure': ('du_failure','cu_failure'),
        'ngap_loss': ('amf_unavailable','cu_failure'),
        'ue_registration_failure': ('amf_unavailable','ngap_loss'),
    }
    triggered = {k for k,(hit,_) in checks.items() if hit}
    for name,(hit,keys) in checks.items():
        cause,investigate,cause_keys = _choose_cause(s,name) if hit else ('NOT_TRIGGERED','No qualifying fault trigger.',())
        evidence_keys = tuple(dict.fromkeys((*keys,*cause_keys)))
        sources = _sources(s,evidence_keys)
        inhibited_by = [parent for parent in upstream.get(name,()) if parent in triggered]
        # A single input source may supply a useful hypothesis but not independent corroboration.
        status = ('NO_TRIGGER' if not hit else
                  'DEPENDENT_SYMPTOM' if inhibited_by else
                  'CORROBORATED_CANDIDATE' if len(sources)>=2 else
                  'INSUFFICIENT_INDEPENDENT_EVIDENCE')
        out.append({
            'scenario':name,'alarm_type':ALARM_NAMES[name], 'status':status,
            'hypothesis_only':True, 'cause_code':cause, 'investigate':investigate,
            'sources':sources,'present_signals':sorted(k for k in evidence_keys if k in s),
            'inhibited_by':inhibited_by,
            'autonomous_action':'FIXTURE_ONLY' if name in RECOVERY_ACTIONS else 'ESCALATE_ONLY',
        })
    return {'schema_version':1,'analysis_mode':'READ_ONLY_STRUCTURED_EVIDENCE',
            'native_evidence_authenticated':False,
            'live_mutations':0,'qualified_scenarios':0,'diagnoses':out}


@dataclass(frozen=True)
class ResearchSafetyContext:
    explicit_opt_in: bool
    disposable_target: bool
    isolated_namespace: bool
    ownership_verified: bool
    monitoring_fresh: bool
    protected_service: bool
    core_healthy: bool
    pending_lifecycle_operation: bool
    emergency_stop: bool = False


class FixtureOnlyAutonomy:
    """Auto-recovery demonstration over an in-memory target ONLY.

    Deliberately lacks a Kubernetes/OSM, subprocess, network, file-writing, or
    production executor method. This cannot recover an actual live workload.
    """
    def __init__(self):
        self.actions = []

    def run(self, scenario: str, context: ResearchSafetyContext, healthy_samples: list[tuple[float, bool]]):
        if scenario not in ALARM_NAMES:
            raise EvidenceError('Unknown recovery scenario')
        required = ('explicit_opt_in','disposable_target','isolated_namespace',
                    'ownership_verified','monitoring_fresh','core_healthy')
        missing = [name for name in required if getattr(context,name) is not True]
        if context.protected_service or context.pending_lifecycle_operation or context.emergency_stop:
            missing.append('protected/pending/emergency-stop gate')
        if scenario not in RECOVERY_ACTIONS:
            missing.append('no validated automatic mutation for this scenario')
        if missing:
            return {'scenario':scenario,'status':'BLOCKED','reasons':missing,'live_mutations':0}
        self.actions.append({'scenario':scenario,'action':RECOVERY_ACTIONS[scenario],
                             'target':'IN_MEMORY_FIXTURE','provenance':'SIMULATED'})
        valid = verify_healthy_window(healthy_samples, seconds=60, max_gap=21)
        return {'scenario':scenario,'status':'SIMULATED_VERIFIED' if valid else 'SIMULATED_UNVERIFIED',
                'action':RECOVERY_ACTIONS[scenario], 'provenance':'SIMULATED',
                'verified_sustained_healthy':valid,'live_mutations':0}


def verify_healthy_window(samples: list[tuple[float, bool]], *, seconds: float, max_gap: float) -> bool:
    """Reject stale intervals/gaps/short runs; fixture trial only, not live proof."""
    if not isinstance(samples,list) or not 2<=len(samples)<=128 or not 0<seconds<=300 or not 0<max_gap<=60:
        return False
    prior=None
    for pair in samples:
        if not isinstance(pair,(tuple,list)) or len(pair)!=2:
            return False
        at,healthy=pair
        if type(at) not in (int,float) or not math.isfinite(at) or type(healthy) is not bool or not healthy:
            return False
        if prior is not None and not 0<at-prior<=max_gap:
            return False
        prior=at
    return samples[-1][0]-samples[0][0]>=seconds


def _fixture_bundle(name: str, *, now=2000000000.) -> dict:
    fixtures = {
        'ue_registration_failure': {'ue_registration_attempt':(True,'nas'),
            'ue_registration_complete':(False,'nas'),'nas_reject':(True,'nas'),
            'ausf_auth_failure':(True,'ausf')},
        'du_failure': {'du_ready':(False,'kubernetes'),'f1_connected':(False,'sctp'),
                       'node_ready':(True,'kubernetes'),'du_oom_killed':(True,'kubernetes')},
        'cu_failure': {'cu_ready':(False,'kubernetes'),'f1_connected':(False,'sctp'),
                       'ngap_connected':(False,'ngap'),'cu_config_failure':(True,'host')},
        'f1_failure':{'f1_connected':(False,'sctp'),'du_ready':(True,'kubernetes'),
                      'cu_ready':(True,'kubernetes'),'f1_path_reachable':(False,'host')},
        'ngap_loss':{'ngap_connected':(False,'sctp'),'amf_ready':(True,'kubernetes'),
                     'cu_ready':(True,'kubernetes'),'ng_setup_identity_mismatch':(True,'ngap')},
        'amf_unavailable':{'amf_ready':(False,'kubernetes'),
                           'amf_service_reachable':(False,'prometheus'),
                           'amf_oom_killed':(True,'kubernetes')},
    }
    return {'schema_version':1,'observations':{
        key:{'value':v,'source':source,'at':now}
        for key,(v,source) in fixtures[name].items()}}


def main(argv=None) -> int:
    parser=argparse.ArgumentParser(description=__doc__)
    group=parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--demo', action='store_true', help='All six independent synthetic cases; no live APIs')
    group.add_argument('--input', type=Path, help='Bounded structured JSON observation bundle; read only')
    args=parser.parse_args(argv)
    if args.demo:
        results=[]
        ctx=ResearchSafetyContext(True,True,True,True,True,False,True,False)
        port=FixtureOnlyAutonomy()
        for name in ALARM_NAMES:
            report=evaluate(_fixture_bundle(name),now=2000000000.)
            item=next(i for i in report['diagnoses'] if i['scenario']==name)
            recovery=port.run(name,ctx,[(0,True),(20,True),(40,True),(60,True)])
            results.append({'diagnosis':item,'recovery':recovery})
        output={'provenance':'SIMULATED','results':results,'live_mutations':0}
    else:
        if args.input.stat().st_size>MAX_JSON_BYTES:
            raise EvidenceError('Evidence bundle exceeds size limit')
        output=evaluate(json.loads(args.input.read_text(encoding='utf8')),
                        now=__import__('time').time())
    print(json.dumps(output,indent=2,sort_keys=True))
    return 0


if __name__=='__main__':
    try:sys.exit(main())
    except (EvidenceError,OSError,ValueError,TypeError) as error:
        # Avoid printing arbitrary exception values or user-provided content.
        print('FAULT_WORKFLOW_ERROR: invalid or unavailable evidence',file=sys.stderr)
        sys.exit(2)
