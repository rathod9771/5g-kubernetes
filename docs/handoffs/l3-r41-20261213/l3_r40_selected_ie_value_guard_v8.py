#!/usr/bin/env python3
"""L3-R40 v8: read-only, value-level checks on selected historical F1AP/NGAP IEs.

Reuses PINNED v7's bounded TShark registry/capture reader. Checks only three
specified integer domains and F1AP transaction agreement. It deliberately does
NOT authenticate an SCTP association, a whole 3GPP procedure, or current Pods.
No packet content, IPs, IDs, raw IEs, tokens or subscriber values are printed.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import stat
import sys
import unittest

REPO = Path('/home/administrator/rajdeep/dell-fresh-installer')
V7 = Path('/home/administrator/Downloads/l3_r40_selected_ie_audit_v7.py')
V7_SHA256 = '30c085d55f3bb868be6f496de9c82240f931226f79f12716fd7bb8016dec9e32'
V7_LIMIT = 256 * 1024
FRAMES = {'NGAP': (117,121), 'F1AP': (135,140)}
F1_TXN = 'f1ap.TransactionID'
F1_DU_ID = 'f1ap.GNB_DU_ID'
NG_CAPACITY = 'ngap.RelativeAMFCapacity'
F1_DU_ID_MAX = (1 << 36) - 1

class Unavailable(RuntimeError):
    pass


def validate_pin(path=None):
    """Verify exact v7 byte identity; never execute unverified local code."""
    path = V7 if path is None else path
    if not re.fullmatch(r'[0-9a-f]{64}', V7_SHA256):
        raise Unavailable('PIN_FORMAT_INVALID')
    try:
        if path.is_symlink() or not path.is_file():
            raise Unavailable('PIN_SOURCE_NOT_REGULAR')
        st = path.stat()
        if not stat.S_ISREG(st.st_mode) or not (1 <= st.st_size <= V7_LIMIT):
            raise Unavailable('PIN_SOURCE_SIZE_INVALID')
        raw = path.read_bytes()
    except OSError:
        raise Unavailable('PIN_SOURCE_UNAVAILABLE') from None
    if hashlib.sha256(raw).hexdigest() != V7_SHA256:
        raise Unavailable('PIN_SOURCE_INTEGRITY_MISMATCH')
    return True


def load_v7():
    validate_pin()
    spec = importlib.util.spec_from_file_location('_pinned_l3_r40_v7', V7)
    if spec is None or spec.loader is None:
        raise Unavailable('PIN_IMPORT_UNAVAILABLE')
    mod = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(mod)
    except (OSError, ImportError, RuntimeError, SyntaxError):
        raise Unavailable('PIN_IMPORT_UNAVAILABLE') from None
    for name in ('read_capture', 'audit', 'Unavailable'):
        if not hasattr(mod, name):
            raise Unavailable('PIN_API_UNAVAILABLE')
    return mod


def numeric(raw):
    """Return one canonical decimal integer, or None (no guessing from labels)."""
    if not isinstance(raw, str) or not re.fullmatch(r'(?:0|[1-9][0-9]{0,19})', raw):
        return None
    return int(raw)


def constraint(available, row, key, upper):
    """Check only the specified numerical range; never emit the decoded value."""
    if key not in available:
        return 'FIELD_UNAVAILABLE_IN_TSHARK'
    if not isinstance(row, dict):
        return 'FRAME_MISSING'
    raw = row.get(key, '')
    if not raw:
        return 'NOT_OBSERVED_IN_DECODE'
    value = numeric(raw)
    if value is None:
        return 'NOT_UNIQUELY_NUMERIC_IN_DECODE'
    if value > upper:
        return 'OUT_OF_RANGE_IN_DECODE'
    return 'IN_RANGE_IN_DECODE'


def transaction(available, request, response):
    if F1_TXN not in available:
        return 'FIELD_UNAVAILABLE_IN_TSHARK'
    if not isinstance(request, dict) or not isinstance(response, dict):
        return 'FRAME_MISSING'
    a = constraint(available, request, F1_TXN, 255)
    b = constraint(available, response, F1_TXN, 255)
    if a != 'IN_RANGE_IN_DECODE' or b != 'IN_RANGE_IN_DECODE':
        return 'REQUEST_' + a if a != 'IN_RANGE_IN_DECODE' else 'RESPONSE_' + b
    return 'MATCH_IN_RANGE' if numeric(request[F1_TXN]) == numeric(response[F1_TXN]) else 'MISMATCH_IN_RANGE'


def report(available, rows, baseline):
    """Pure classifier: consumes in-memory decode; emits no sensitive values."""
    if not isinstance(available, set) or not isinstance(rows, dict) or not isinstance(baseline, dict):
        raise Unavailable('INVALID_OFFLINE_DECODE')
    protocols = baseline.get('protocols')
    if not isinstance(protocols, dict) or set(protocols) != {'F1AP', 'NGAP'}:
        raise Unavailable('INVALID_V7_BASELINE')
    result = {
        'schema': 'l3-r40-historical-selected-ie-value-guard-v8',
        'source': 'HISTORICAL_LOCAL_PCAP_ONLY',
        'baseline': 'PINNED_V7_SELECTED_IE_AUDIT',
        'capture_files_modified': 0,
        'captures_started': 0,
        'kubernetes_mutations': 0,
        'journal_writes': 0,
        'recovery_executor': 'DISABLED',
        'current_pod_identity_bound': False,
        'sctp_association_authenticated': False,
        'complete_3gpp_conformance_validated': False,
        'protocol_procedure_authenticated': False,
        'checks': {},
        'note': 'Three selected integer-domain checks and F1 transaction comparison only; other values and complete ASN.1 constraints unverified.',
    }
    f1_request, f1_response = (rows.get(n) for n in FRAMES['F1AP'])
    ng_request, ng_response = (rows.get(n) for n in FRAMES['NGAP'])
    f1_base, ng_base = protocols['F1AP'], protocols['NGAP']
    if not isinstance(f1_base, dict) or not isinstance(ng_base, dict):
        raise Unavailable('INVALID_V7_BASELINE')
    f1_txn = transaction(available, f1_request, f1_response)
    du_id = constraint(available, f1_request, F1_DU_ID, F1_DU_ID_MAX)
    ng_capacity = constraint(available, ng_response, NG_CAPACITY, 255)
    f1_presence = f1_base.get('state') == 'SELECTED_IE_FIELDS_PRESENT_HISTORICAL_NOT_PROOF'
    ng_presence = ng_base.get('state') == 'SELECTED_IE_FIELDS_PRESENT_HISTORICAL_NOT_PROOF'
    result['checks']['F1AP'] = {
        'selected_ie_presence': 'PRESENT_IN_V7' if f1_presence else 'INCOMPLETE_OR_UNAVAILABLE_IN_V7',
        'transaction_id_0_to_255_and_agreement': f1_txn,
        'gnb_du_id_0_to_68719476735': du_id,
        'state': 'SELECTED_VALUE_CHECKS_PASS_HISTORICAL_NOT_PROOF' if
            f1_presence and f1_txn == 'MATCH_IN_RANGE' and du_id == 'IN_RANGE_IN_DECODE'
            else 'SELECTED_VALUE_CHECK_INCOMPLETE_OR_CONTRADICTED',
    }
    result['checks']['NGAP'] = {
        'selected_ie_presence': 'PRESENT_IN_V7' if ng_presence else 'INCOMPLETE_OR_UNAVAILABLE_IN_V7',
        'relative_amf_capacity_0_to_255': ng_capacity,
        'state': 'SELECTED_VALUE_CHECKS_PASS_HISTORICAL_NOT_PROOF' if
            ng_presence and ng_capacity == 'IN_RANGE_IN_DECODE'
            else 'SELECTED_VALUE_CHECK_INCOMPLETE_OR_CONTRADICTED',
    }
    return result


class Tests(unittest.TestCase):
    def setUp(self):
        self.keys = {F1_TXN, F1_DU_ID, NG_CAPACITY}
        self.rows = {117: {}, 121: {NG_CAPACITY: '64'},
                     135: {F1_TXN: '7', F1_DU_ID: '3584'},
                     140: {F1_TXN: '7'}}
        self.base = {'protocols': {
            p: {'state': 'SELECTED_IE_FIELDS_PRESENT_HISTORICAL_NOT_PROOF'}
            for p in ('F1AP', 'NGAP')}}

    def test_pin_format(self):
        self.assertTrue(re.fullmatch(r'[0-9a-f]{64}', V7_SHA256))
    def test_zero_and_max_numeric(self):
        self.assertEqual(numeric('0'), 0)
        self.assertEqual(numeric('68719476735'), F1_DU_ID_MAX)
    def test_rejects_ambiguous_or_noncanonical_numeric(self):
        for value in ('-1', '+1', '01', '0x12', '1,2', '1.0', '0 1', '1\n2', '', 'X'*100):
            self.assertIsNone(numeric(value), repr(value))
    def test_f1_transaction_agreement(self):
        self.assertEqual(transaction(self.keys,self.rows[135],self.rows[140]),'MATCH_IN_RANGE')
    def test_f1_transaction_mismatch(self):
        self.rows[140][F1_TXN]='8'
        self.assertEqual(transaction(self.keys,self.rows[135],self.rows[140]),'MISMATCH_IN_RANGE')
    def test_f1_transaction_out_of_range(self):
        self.rows[135][F1_TXN]='256'
        self.assertEqual(transaction(self.keys,self.rows[135],self.rows[140]),'REQUEST_OUT_OF_RANGE_IN_DECODE')
    def test_f1_transaction_multiple(self):
        self.rows[140][F1_TXN]='7,8'
        self.assertEqual(transaction(self.keys,self.rows[135],self.rows[140]),'RESPONSE_NOT_UNIQUELY_NUMERIC_IN_DECODE')
    def test_du_id_upper_bound(self):
        self.rows[135][F1_DU_ID] = str(F1_DU_ID_MAX)
        self.assertEqual(constraint(self.keys,self.rows[135],F1_DU_ID,F1_DU_ID_MAX),'IN_RANGE_IN_DECODE')
        self.rows[135][F1_DU_ID] = str(F1_DU_ID_MAX+1)
        self.assertEqual(constraint(self.keys,self.rows[135],F1_DU_ID,F1_DU_ID_MAX),'OUT_OF_RANGE_IN_DECODE')
    def test_capacity_upper_bound(self):
        self.rows[121][NG_CAPACITY]='255'
        self.assertEqual(constraint(self.keys,self.rows[121],NG_CAPACITY,255),'IN_RANGE_IN_DECODE')
        self.rows[121][NG_CAPACITY]='256'
        self.assertEqual(constraint(self.keys,self.rows[121],NG_CAPACITY,255),'OUT_OF_RANGE_IN_DECODE')
    def test_missing_field_never_passes(self):
        self.keys.remove(F1_DU_ID)
        self.assertEqual(constraint(self.keys,self.rows[135],F1_DU_ID,F1_DU_ID_MAX),'FIELD_UNAVAILABLE_IN_TSHARK')
    def test_missing_frame_never_passes(self):
        self.assertEqual(constraint(self.keys,None,F1_DU_ID,F1_DU_ID_MAX),'FRAME_MISSING')
    def test_all_pass_but_never_procedure_authentication(self):
        out = report(self.keys,self.rows,self.base)
        self.assertEqual(out['checks']['F1AP']['state'],'SELECTED_VALUE_CHECKS_PASS_HISTORICAL_NOT_PROOF')
        self.assertEqual(out['checks']['NGAP']['state'],'SELECTED_VALUE_CHECKS_PASS_HISTORICAL_NOT_PROOF')
        self.assertFalse(out['protocol_procedure_authenticated'])
        self.assertFalse(out['sctp_association_authenticated'])
    def test_baseline_incomplete_blocks_pass(self):
        self.base['protocols']['NGAP']['state'] = 'SELECTED_IE_CHECK_INCOMPLETE_OR_UNMATCHED'
        self.assertNotIn('PASS',report(self.keys,self.rows,self.base)['checks']['NGAP']['state'])
    def test_missing_numeric_cannot_pass(self):
        self.rows[121][NG_CAPACITY]=''
        self.assertEqual(report(self.keys,self.rows,self.base)['checks']['NGAP']['relative_amf_capacity_0_to_255'],
                         'NOT_OBSERVED_IN_DECODE')
    def test_no_ids_or_sensitive_values_in_report(self):
        self.rows[135][F1_DU_ID] = '68000000000'
        self.rows[121][NG_CAPACITY] = '123'
        serialized=json.dumps(report(self.keys,self.rows,self.base))
        self.assertNotIn('68000000000',serialized)
        self.assertNotIn('3584',serialized)
        self.assertNotIn('"123"', serialized)
        self.assertNotIn('"7"',serialized)
    def test_report_rejects_malformed_baseline(self):
        with self.assertRaises(Unavailable): report(self.keys,self.rows,{'protocols':{}})
    def test_report_does_not_modify_source(self):
        before=json.dumps(self.rows,sort_keys=True)
        report(self.keys,self.rows,self.base)
        self.assertEqual(json.dumps(self.rows,sort_keys=True),before)


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    group=p.add_mutually_exclusive_group(required=True)
    group.add_argument('--self-test',action='store_true')
    group.add_argument('--verify-v7',action='store_true')
    group.add_argument('--inspect-existing',action='store_true')
    args=p.parse_args(argv)
    if args.self_test:
        suite=unittest.defaultTestLoader.loadTestsFromTestCase(Tests)
        result=unittest.TextTestRunner(verbosity=0).run(suite)
        if not result.wasSuccessful() or result.testsRun != 17: return 1
        print('L3_R40_V8_VALUE_GUARD_SELF_TEST=PASS (17 cases); NO_EXTERNAL_READS')
        return 0
    if Path.cwd().resolve()!=REPO or not (REPO/'.git').is_dir():
        print('L3_R40_V8=BLOCKED: must run from original Dell repository',file=sys.stderr)
        return 2
    try:
        mod=load_v7()
        print('L3_R40_V8_PINNED_V7_INTEGRITY=PASS; no PCAP mutation')
        if args.verify_v7:
            print('L3_R40_V8_EXTRACTION=NOT_RUN')
            return 0
        available,rows=mod.read_capture()
        base=mod.audit(available,rows)
        print(json.dumps(report(available,rows,base),sort_keys=True,indent=2,allow_nan=False))
        print('L3_R40_V8_HISTORICAL_VALUE_GUARD=COMPLETE')
        return 0
    except Unavailable as exc:
        print('L3_R40_V8=BLOCKED: '+str(exc),file=sys.stderr)
        return 2
    except Exception as exc:
        if type(exc).__name__ == 'Unavailable':
            category=str(exc)
            if not re.fullmatch(r'[A-Z][A-Z0-9_]{2,80}',category): category='V7_EXTRACTION_UNAVAILABLE'
            print('L3_R40_V8=BLOCKED: '+category,file=sys.stderr)
        else:
            print('L3_R40_V8=BLOCKED: BOUNDED_OFFLINE_VALIDATION_UNAVAILABLE',file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
