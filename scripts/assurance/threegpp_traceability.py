"""3GPP cause traceability for Dell Layer-3 six-scenario *offline* diagnosis.

Read-only, additive metadata adapter. Does NOT parse NAS or ASN.1 packets and
cannot establish that a message was observed on Dell. The caller supplies
untrusted, sanitized cause assertions; matching them to a 3GPP vocabulary
is NOT authentication or root-cause proof. No Kubernetes/SSH/OSM/network calls.

Selected references (cause vocabulary, not an exhaustive list):
- TS 24.501, clauses 5.5.1.2.5, Annex A.2 and A.3 (NAS 5GMM).
- TS 38.473, clauses 9.2.1.6 and 9.3.1.2 (F1AP).
- TS 38.413, clauses 9.2.6.3 and 9.3.1.2 (NGAP).
- TS 28.111 for fault management framework, NOT Kubernetes failure codes.

Usage:
  python3 -B -m scripts.assurance.threegpp_traceability --matrix
  python3 -B -m scripts.assurance.threegpp_traceability --fixture-demo

Directly within /home/administrator/rajdeep/dell-fresh-installer only.
"""
from __future__ import annotations
import argparse
import json
import sys
from typing import Any

SCENARIOS = (
    'ue_registration_failure', 'du_failure', 'cu_failure',
    'f1_failure', 'ngap_loss', 'amf_unavailable',
)

# Strings are normalized diagnostic labels, not claimed numeric ASN.1 enum indices.
# Only carefully selected cause vocabulary is implemented. Unlisted != invalid 3GPP.
NAS_REJECT = {
    7: ('5GS_SERVICES_NOT_ALLOWED', 'SUBSCRIPTION_OR_POLICY', 'A.2'),
    11: ('PLMN_NOT_ALLOWED', 'PLMN_OR_SUBSCRIPTION_POLICY', 'A.2'),
    12: ('TRACKING_AREA_NOT_ALLOWED', 'TRACKING_AREA_POLICY', 'A.2'),
    13: ('ROAMING_NOT_ALLOWED_IN_TRACKING_AREA', 'ROAMING_POLICY', 'A.2'),
    15: ('NO_SUITABLE_CELLS_IN_TRACKING_AREA', 'TRACKING_AREA_OR_CELL_POLICY', 'A.2'),
    22: ('CONGESTION', 'NETWORK_CONGESTION', 'A.3'),
    27: ('N1_MODE_NOT_ALLOWED', 'ACCESS_OR_SUBSCRIPTION_POLICY', 'A.2'),
    62: ('NO_NETWORK_SLICES_AVAILABLE', 'SLICE_AVAILABILITY', 'A.3'),
    73: ('SERVING_NETWORK_NOT_AUTHORIZED', 'SERVING_NETWORK_AUTHORIZATION', 'A.3'),
}
# The UE sends these causes in AUTHENTICATION FAILURE, not REGISTRATION REJECT.
NAS_AUTH_FAILURE = {
    20: ('MAC_FAILURE', 'AUTHENTICATION_MAC_CHECK', 'A.3'),
    21: ('SYNCH_FAILURE', 'AUTHENTICATION_SEQUENCE_NUMBER', 'A.3'),
}

# TS 38.473 9.3.1.2 Cause IE.
F1_CAUSES = {
    ('radioNetwork', 'plmn-not-served-by-the-gnb-cu'): ('PLMN_NOT_SERVED_BY_CU', 'PLMN_OR_CU_CONFIGURATION'),
    ('radioNetwork', 'cell-not-available'): ('CELL_NOT_AVAILABLE', 'CELL_AVAILABILITY'),
    ('transport', 'transport-resource-unavailable'): ('TRANSPORT_RESOURCE_UNAVAILABLE', 'TRANSPORT_RESOURCE_CAPACITY'),
    ('protocol', 'semantic-error'): ('SEMANTIC_ERROR', 'PROTOCOL_INTEROPERABILITY'),
    ('misc', 'control-processing-overload'): ('CONTROL_PROCESSING_OVERLOAD', 'NODE_OVERLOAD'),
    ('misc', 'hardware-failure'): ('HARDWARE_FAILURE', 'NODE_HARDWARE'),
}
# TS 38.413 9.3.1.2 Cause IE.
NG_CAUSES = {
    ('misc', 'unknown-plmn-or-snpn'): ('UNKNOWN_PLMN_OR_SNPN', 'PLMN_OR_AMF_CONFIGURATION'),
    ('misc', 'control-processing-overload'): ('CONTROL_PROCESSING_OVERLOAD', 'AMF_OR_NODE_OVERLOAD'),
    ('misc', 'hardware-failure'): ('HARDWARE_FAILURE', 'NODE_HARDWARE'),
    ('transport', 'transport-resource-unavailable'): ('TRANSPORT_RESOURCE_UNAVAILABLE', 'TRANSPORT_RESOURCE_CAPACITY'),
    ('protocol', 'semantic-error'): ('SEMANTIC_ERROR', 'PROTOCOL_INTEROPERABILITY'),
    ('nas', 'authentication-failure'): ('AUTHENTICATION_FAILURE', 'NAS_AUTHENTICATION_PROCEDURE'),
}

# Kubernetes source events are NOT standardized 3GPP protocol causes.
INFRA_EVENTS = {
    ('du', 'OOMKilled'): ('du_failure', 'DU_OOM', 'MEMORY_LIMIT_OR_PRESSURE'),
    ('cu', 'OOMKilled'): ('cu_failure', 'CU_OOM', 'MEMORY_LIMIT_OR_PRESSURE'),
    ('amf', 'OOMKilled'): ('amf_unavailable', 'AMF_OOM', 'MEMORY_LIMIT_OR_PRESSURE'),
    ('du', 'ConfigError'): ('du_failure', 'DU_CONFIG', 'CONFIGURATION'),
    ('cu', 'ConfigError'): ('cu_failure', 'CU_CONFIG', 'CONFIGURATION'),
    ('amf', 'ConfigError'): ('amf_unavailable', 'AMF_CONFIG', 'CONFIGURATION'),
}

MATRIX = {
    'ue_registration_failure': {
        '3gpp_refs': ['TS 24.501 5.5.1.2.5 / Annex A', 'TS 23.502 registration procedure', 'TS 38.331 RRC'],
        'observables': ['NAS registration outcome', '5GMM cause and exact NAS message', 'RRC and AMF correlation'],
        'non_3gpp': ['AUSF/UDM service errors', 'pod readiness and restarts'],
    },
    'du_failure': {
        '3gpp_refs': ['TS 38.473 F1AP', 'TS 28.111 fault management'],
        'observables': ['F1AP loss or failure as possible symptom'],
        'non_3gpp': ['DU pod OOMKilled', 'DU process exit', 'node health'],
    },
    'cu_failure': {
        '3gpp_refs': ['TS 38.473 F1AP', 'TS 38.413 NGAP', 'TS 28.111 fault management'],
        'observables': ['F1AP and NGAP loss as possible symptoms'],
        'non_3gpp': ['CU pod OOMKilled', 'CU process exit', 'node health'],
    },
    'f1_failure': {
        '3gpp_refs': ['TS 38.473 9.2.1.6 / 9.3.1.2'],
        'observables': ['F1 Setup Failure plus Cause IE', 'SCTP association health'],
        'non_3gpp': ['IP path reachability', 'CU/DU process health'],
    },
    'ngap_loss': {
        '3gpp_refs': ['TS 38.413 9.2.6.3 / 9.3.1.2'],
        'observables': ['NG Setup Failure plus Cause IE', 'SCTP association health'],
        'non_3gpp': ['IP path reachability', 'CU/AMF process health'],
    },
    'amf_unavailable': {
        '3gpp_refs': ['TS 38.413 NGAP', 'TS 23.502 registration procedure', 'TS 28.111 fault management'],
        'observables': ['NGAP disconnect as possible symptom'],
        'non_3gpp': ['AMF pod readiness', 'AMF OOMKilled', 'service endpoint health'],
    },
}

class CauseInputError(ValueError):
    pass


def classify_case(case: dict[str, Any]) -> dict[str, Any]:
    """Classify one *untrusted* sanitized case; never confirm a live fault."""
    if not isinstance(case, dict) or len(case) > 7 or case.get('schema') != 1:
        raise CauseInputError('Invalid case schema')
    if case.get('provenance') not in ('OFFLINE_FIXTURE', 'UNTRUSTED_SANITIZED_METADATA'):
        raise CauseInputError('Only untrusted sanitized metadata is accepted')
    protocol = case.get('protocol')
    if protocol not in ('NAS_5GMM', 'F1AP', 'NGAP', 'KUBERNETES'):
        raise CauseInputError('Unsupported protocol/source')
    expected = {'schema', 'provenance', 'protocol', 'message', 'cause'} if protocol == 'NAS_5GMM' else (
        {'schema', 'provenance', 'protocol', 'message', 'cause_group', 'cause'} if protocol in ('F1AP', 'NGAP') else
        {'schema', 'provenance', 'protocol', 'component', 'event'})
    if set(case) != expected:
        raise CauseInputError('Unexpected fields: raw identifiers and payloads are prohibited')
    if protocol == 'NAS_5GMM':
        msg = case['message']
        if msg not in ('REGISTRATION_REJECT', 'AUTHENTICATION_FAILURE'):
            raise CauseInputError('NAS message not supported')
        cause = case['cause']
        if type(cause) is not int or not 0 <= cause <= 255:
            raise CauseInputError('NAS cause must be a numeric 5GMM cause 0..255')
        table = NAS_REJECT if msg == 'REGISTRATION_REJECT' else NAS_AUTH_FAILURE
        found = table.get(cause)
        if found:
            name, category, clause = found
            result = {'mapping': 'STANDARD_3GPP_CAUSE', 'cause_label': name, 'category': category,
                      'specification': 'TS 24.501', 'clause': clause,
                      'scenario': 'ue_registration_failure', 'network_function_proven_failed': False}
        else:
            result = {'mapping': 'UNMAPPED_OR_WRONG_MESSAGE_CAUSE', 'cause_label': 'UNKNOWN',
                      'category': 'REVIEW_EXACT_NAS_MESSAGE', 'specification': 'TS 24.501',
                      'clause': 'Annex A', 'scenario': 'ue_registration_failure',
                      'network_function_proven_failed': False}
    elif protocol in ('F1AP', 'NGAP'):
        expected_message = 'F1_SETUP_FAILURE' if protocol == 'F1AP' else 'NG_SETUP_FAILURE'
        if case['message'] != expected_message:
            raise CauseInputError('This adapter only supports setup failure messages')
        group, cause = case['cause_group'], case['cause']
        if not isinstance(group, str) or not isinstance(cause, str) or len(cause) > 80:
            raise CauseInputError('Invalid enumerated Cause IE')
        table = F1_CAUSES if protocol == 'F1AP' else NG_CAUSES
        found = table.get((group, cause))
        if found:
            name, category = found
            mapping = 'STANDARD_3GPP_CAUSE'
        else:
            name, category, mapping = 'UNKNOWN', 'REVIEW_ASN1_CAUSE_AND_RELEASE', 'UNMAPPED_OR_WRONG_GROUP'
        result = {'mapping': mapping, 'cause_label': name, 'category': category,
                  'specification': 'TS 38.473' if protocol == 'F1AP' else 'TS 38.413',
                  'clause': '9.3.1.2', 'scenario': 'f1_failure' if protocol == 'F1AP' else 'ngap_loss',
                  'network_function_proven_failed': False,
                  'setup_failure_is_not_sctp_disconnect': True}
    else:
        key = (case['component'], case['event'])
        if any(not isinstance(x, str) or len(x) > 20 for x in key):
            raise CauseInputError('Invalid Kubernetes source')
        info = INFRA_EVENTS.get(key)
        if info is None:
            result = {'mapping': 'UNMAPPED_INFRA_EVENT', 'cause_label': 'UNKNOWN',
                      'category': 'REVIEW_RUNTIME_EVENT', 'specification': None,
                      'clause': None, 'scenario': None, 'network_function_proven_failed': False}
        else:
            scenario, name, category = info
            result = {'mapping': 'NON_3GPP_INFRASTRUCTURE_EVENT', 'cause_label': name,
                      'category': category, 'specification': None, 'clause': None,
                      'scenario': scenario, 'network_function_proven_failed': False}
    return {**result, 'root_cause_status': 'HYPOTHESIS_REQUIRES_CORROBORATION',
            'input_provenance': case['provenance'], 'live_fault_qualified': False,
            'autonomous_recovery': 'DISABLED', 'live_mutations': 0}


def annotate_diagnoses(diagnoses: dict[str, Any], cases: list[dict[str, Any]]) -> dict[str, Any]:
    """Attach traceability to existing research_faults.evaluate() without altering alarms."""
    if not isinstance(diagnoses, dict) or not isinstance(diagnoses.get('diagnoses'), list):
        raise CauseInputError('Expected result from research_faults.evaluate()')
    if not isinstance(cases, list) or len(cases) > 24:
        raise CauseInputError('Maximum 24 cause assertions')
    annotations: dict[str, list] = {name: [] for name in SCENARIOS}
    for case in cases:
        classification = classify_case(case)
        scenario = classification['scenario']
        if scenario:
            annotations[scenario].append(classification)
    output = []
    seen = set()
    for entry in diagnoses['diagnoses']:
        if not isinstance(entry, dict) or entry.get('scenario') not in SCENARIOS:
            raise CauseInputError('Unexpected diagnostic scenario')
        scenario = entry['scenario']
        if scenario in seen:
            raise CauseInputError('Duplicate diagnostic scenario')
        seen.add(scenario)
        output.append({
            'scenario': scenario,
            'original_status': entry.get('status', 'UNKNOWN'),
            'original_cause_code': entry.get('cause_code', 'UNKNOWN'),
            'standard_traceability': annotations[scenario],
            'native_fault_qualified': False,
        })
    return {'mode': 'OFFLINE_3GPP_TRACEABILITY_ANNOTATION', 'diagnoses': output,
            'original_diagnosis_unchanged': True,
            'standard_mapping_is_not_live_confirmation': True,
            'autonomous_recovery': 'DISABLED', 'live_mutations': 0}


def sample_cases() -> list[dict]:
    # All sample assertions are SYNTHETIC. They must never be displayed as Dell captures.
    d = {'schema': 1, 'provenance': 'OFFLINE_FIXTURE'}
    return [
        {**d, 'protocol': 'NAS_5GMM', 'message': 'REGISTRATION_REJECT', 'cause': 11},
        {**d, 'protocol': 'NAS_5GMM', 'message': 'AUTHENTICATION_FAILURE', 'cause': 20},
        {**d, 'protocol': 'KUBERNETES', 'component': 'du', 'event': 'OOMKilled'},
        {**d, 'protocol': 'KUBERNETES', 'component': 'cu', 'event': 'ConfigError'},
        {**d, 'protocol': 'F1AP', 'message': 'F1_SETUP_FAILURE',
         'cause_group': 'radioNetwork', 'cause': 'plmn-not-served-by-the-gnb-cu'},
        {**d, 'protocol': 'NGAP', 'message': 'NG_SETUP_FAILURE',
         'cause_group': 'misc', 'cause': 'unknown-plmn-or-snpn'},
        {**d, 'protocol': 'KUBERNETES', 'component': 'amf', 'event': 'OOMKilled'},
    ]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    g = parser.add_mutually_exclusive_group(required=True)
    g.add_argument('--matrix', action='store_true')
    g.add_argument('--fixture-demo', action='store_true')
    args = parser.parse_args(argv)
    if args.matrix:
        out = {'mode': 'REFERENCE_MATRIX_ONLY', 'scenarios': MATRIX,
               'live_faults_qualified': 0, 'autonomous_recovery': 'DISABLED', 'live_mutations': 0}
    else:
        out = {'mode': 'OFFLINE_FIXTURE_CAUSE_MAPPING', 'cases': [classify_case(case) for case in sample_cases()],
               'live_faults_qualified': 0, 'autonomous_recovery': 'DISABLED', 'live_mutations': 0}
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0

if __name__ == '__main__':
    sys.exit(main())
