"""L3-R38 offline-only fail-closed binding contracts; no external reads."""
from __future__ import annotations
import copy
import importlib.util
from pathlib import Path
import tempfile
import unittest

SRC=Path(__file__).resolve().parents[1]/'scripts/assurance/l3_r38_protocol_telemetry_overlay.py'
spec=importlib.util.spec_from_file_location('l3_r38_protocol_telemetry_overlay_testsubject',SRC)
b=importlib.util.module_from_spec(spec)
spec.loader.exec_module(b)
NOW=2000000000.0

def reconciliation():
    return {
        'schema':b.SOURCE_SCHEMA,
        'status':'READ_ONLY_RECONCILED',
        'source_integrity':'PINNED_51_FILES_PASS',
        'governance':'OBSERVE_ONLY',
        'executor':'DISABLED',
        'historical_isolated_validation':'HISTORICAL_ISOLATED_ONLY',
        'current_procedure_authentication':'NOT_ESTABLISHED',
        'runtime_f1ap_ngap':'PENDING_EXISTING_PCAP_DECODE',
        'journal_writes':0,'kubernetes_mutations':0,
        'six_scenario_inventory_count':6,
        'pod_name_agreement_pre_post':True,
        'uid_and_image_stable_pre_post':True,
        'marker_assessment':{'native_protocol_setup_verified':False,'fresh_failure_evidence_qualified':False},
        'current_pod_identity':{role:{'pod_name':role+'-pod','pod_uid':role+'-uid','image_id':'sha256:'+role}
                                for role in b.ROLES},
        'transport_readiness':'TRANSPORT_AND_READINESS_OK',
    }

def collector():
    return {'observed_at':NOW-12,'active_scenario':'cran-srsran',
            'kubernetes':{'provenance':'LIVE','observed_at':NOW-10,'truncated':False,
                'value':[{'name':role+'-pod','uid':role+'-uid','ready':True} for role in b.ROLES]}}

class OverlayTests(unittest.TestCase):
    def test_success_never_claims_procedure(self):
        out=b.compose(collector(),reconciliation(),now=NOW)
        self.assertEqual(out['status'],'READ_ONLY_TELEMETRY_OVERLAY_BOUND')
        self.assertEqual(out['f1ap_setup'],'NOT_AUTHENTICATED')
        self.assertEqual(out['alarms_emitted'],0)
        self.assertEqual(out['journal_writes'],0)
        self.assertEqual(out['recovery_executor'],'DISABLED')
    def test_uid_mismatch_inconclusive(self):
        a=collector();a['kubernetes']['value'][0]['uid']='different'
        self.assertEqual(b.compose(a,reconciliation(),now=NOW)['reason'],'COLLECTOR_ROLE_UID_MISMATCH')
    def test_missing_role_inconclusive(self):
        a=collector();a['kubernetes']['value'].pop()
        self.assertEqual(b.compose(a,reconciliation(),now=NOW)['reason'],'COLLECTOR_ROLE_IDENTITY_NOT_IN_ACTIVE_SCOPE')
    def test_stale_data_inconclusive(self):
        a=collector();a['observed_at']=NOW-999
        self.assertEqual(b.compose(a,reconciliation(),now=NOW)['reason'],'COLLECTOR_TIMESTAMP_STALE_OR_UNCORRELATED')
    def test_truncated_data_inconclusive(self):
        a=collector();a['kubernetes']['truncated']=True
        self.assertEqual(b.compose(a,reconciliation(),now=NOW)['reason'],'COLLECTOR_KUBERNETES_NOT_COMPLETE')
    def test_no_live_provenance_inconclusive(self):
        a=collector();a['kubernetes']['provenance']='STALE'
        self.assertEqual(b.compose(a,reconciliation(),now=NOW)['reason'],'COLLECTOR_KUBERNETES_NOT_COMPLETE')
    def test_duplicate_pod_name_inconclusive(self):
        a=collector();a['kubernetes']['value'].append(copy.deepcopy(a['kubernetes']['value'][0]))
        self.assertEqual(b.compose(a,reconciliation(),now=NOW)['reason'],'COLLECTOR_POD_NAME_AMBIGUOUS')
    def test_governance_change_rejected(self):
        a=reconciliation();a['governance']='AUTO'
        with self.assertRaises(b.EvidenceUnavailable):b.compose(collector(),a,now=NOW)
    def test_procedure_promotion_rejected(self):
        a=reconciliation();a['current_procedure_authentication']='ESTABLISHED'
        with self.assertRaises(b.EvidenceUnavailable):b.compose(collector(),a,now=NOW)
    def test_marker_promotion_rejected(self):
        a=reconciliation();a['marker_assessment']['native_protocol_setup_verified']=True
        with self.assertRaises(b.EvidenceUnavailable):b.compose(collector(),a,now=NOW)
    def test_incomplete_source_identity_rejected(self):
        a=reconciliation();del a['current_pod_identity']['amf']
        with self.assertRaises(b.EvidenceUnavailable):b.compose(collector(),a,now=NOW)
    def test_no_raw_details_leak(self):
        a=collector();a['subscriber_secret']='imsi-123456'
        r=reconciliation();r['current_pod_identity']['cu']['pod_name']='cu-private-identity'
        a['kubernetes']['value'][0]['name']='cu-private-identity'
        out=b.compose(a,r,now=NOW)
        import json
        s=json.dumps(out)
        self.assertNotIn('imsi-',s)
        self.assertNotIn('private-identity',s)
        self.assertTrue(out['evidence_bound_to_collector'])
