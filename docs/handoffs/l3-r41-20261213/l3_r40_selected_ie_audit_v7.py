#!/usr/bin/env python3
"""L3-R40 v7: bounded-stream registry + selected-IE audit of an EXISTING capture.

No capture, Kubernetes, journal, network, or source mutations. Never emits raw
protocol values (DU IDs, PLMN, GUAMI, transaction IDs, IPs, tags, subscriber data).
This is selective dissector visibility, not 3GPP conformance or runtime proof.
"""
from __future__ import annotations

import argparse
import json
import math
import selectors
import os
from pathlib import Path
import re
import stat
import time
import subprocess
import sys
import unittest
from unittest import mock
import tempfile

PCAP = Path('/home/administrator/rajdeep/install-logs/protocol-captures/cran-srsran-setup-20261127T053117Z.pcap')
REPO = Path('/home/administrator/rajdeep/dell-fresh-installer')
LIMIT_PCAP = 128 * 1024 * 1024
MAX_REGISTRY = 192 * 1024 * 1024  # counted while streaming; never buffered whole
MAX_OUTPUT = 256 * 1024
MAX_REGISTRY_LINE = 65536
FRAMES = {
    'NGAP': (117, 121),
    'F1AP': (135, 140),
}

# Public, fixed names from Wireshark's dissector registry. Only booleans are emitted.
# "selected" is intentional: presence does not establish value correctness or
# completeness under a particular 3GPP release.
IE_FIELDS = {
    'NGAP': {
        'request': {
            'GlobalRANNodeID': 'ngap.GlobalRANNodeID',
            'SupportedTAList': 'ngap.SupportedTAList',
            'PagingDRX': 'ngap.PagingDRX',
        },
        'response': {
            'AMFName': 'ngap.AMFName',
            'ServedGUAMIList': 'ngap.ServedGUAMIList',
            'RelativeAMFCapacity': 'ngap.RelativeAMFCapacity',
            'PLMNSupportList': 'ngap.PLMNSupportList',
        },
    },
    'F1AP': {
        'request': {
            'TransactionID': 'f1ap.TransactionID',
            'GNB_DU_ID': 'f1ap.GNB_DU_ID',
            'RRC_Version': 'f1ap.RRC_Version_element',
        },
        'response': {
            'TransactionID': 'f1ap.TransactionID',
            'RRC_Version': 'f1ap.RRC_Version_element',
        },
    },
}
OPTIONAL_FIELDS = {
    'F1AP': {'GNB_DU_Served_Cells_List': 'f1ap.GNB_DU_Served_Cells_List',
             'Latest_RRC_Version_Enhanced': 'f1ap.Latest_RRC_Version_Enhanced'},
}
EXPECTED_PDUS = {
    'NGAP': ('ngap.NGAP_PDU', 'ngap.procedureCode', '21'),
    'F1AP': ('f1ap.F1AP_PDU', 'f1ap.procedureCode', '1'),
}
STATIC_FIELDS = ('frame.number', 'f1ap.F1AP_PDU', 'f1ap.procedureCode',
                 'ngap.NGAP_PDU', 'ngap.procedureCode')
ALL_FIELDS = tuple(dict.fromkeys(STATIC_FIELDS + tuple(
    f for roles in IE_FIELDS.values() for group in roles.values() for f in group.values()) +
    tuple(f for group in OPTIONAL_FIELDS.values() for f in group.values())))


class Unavailable(RuntimeError):
    pass


def bounded_run(cmd, *, timeout, limit):
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           stdin=subprocess.DEVNULL, timeout=timeout, check=False,
                           env={**os.environ, 'TZ': 'UTC'})
    except (OSError, subprocess.TimeoutExpired):
        raise Unavailable('bounded tshark process unavailable') from None
    if p.returncode or len(p.stdout) > limit:
        raise Unavailable('bounded tshark output unavailable')
    return p.stdout


def parse_registry(blob):
    names = set()
    for line in blob.decode('utf-8', errors='replace').splitlines():
        parts = line.split('\t')
        if len(parts) > 2 and parts[0] == 'F':
            names.add(parts[2])
    return names


def scan_registry(*, command=None, timeout=35, limit=MAX_REGISTRY):
    """Stream TShark's potentially large registry with byte/time/line bounds.

    Only field *names* from the reviewed allowlist are retained. The full
    registry never enters a Python bytes object and is never printed/saved.
    """
    command = ['tshark', '-G', 'fields'] if command is None else command
    needed = set(ALL_FIELDS)
    seen = set()
    total = 0
    pending = bytearray()
    start = time.monotonic()
    proc = None
    selector = selectors.DefaultSelector()
    try:
        try:
            proc = subprocess.Popen(command, stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL,
                                    stdin=subprocess.DEVNULL,
                                    env={**os.environ, 'TZ': 'UTC', 'LC_ALL': 'C'})
            selector.register(proc.stdout, selectors.EVENT_READ)
        except OSError:
            raise Unavailable('REGISTRY_START_FAILED') from None
        while True:
            left = timeout - (time.monotonic() - start)
            if left <= 0:
                raise Unavailable('REGISTRY_TIMEOUT')
            if not selector.select(left):
                raise Unavailable('REGISTRY_TIMEOUT')
            chunk = os.read(proc.stdout.fileno(), 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                raise Unavailable('REGISTRY_BYTE_LIMIT')
            pending.extend(chunk)
            while True:
                i = pending.find(b'\n')
                if i < 0:
                    break
                if i > MAX_REGISTRY_LINE:
                    raise Unavailable('REGISTRY_LINE_LIMIT')
                line = bytes(pending[:i]).rstrip(b'\r')
                del pending[:i+1]
                if line.startswith(b'F\t'):
                    parts = line.split(b'\t', 3)
                    if len(parts) >= 3:
                        key = parts[2].decode('ascii', 'replace')
                        if key in needed:
                            seen.add(key)
            if len(pending) > MAX_REGISTRY_LINE:
                raise Unavailable('REGISTRY_LINE_LIMIT')
        if pending:
            if len(pending) > MAX_REGISTRY_LINE:
                raise Unavailable('REGISTRY_LINE_LIMIT')
            if pending.startswith(b'F\t'):
                parts = bytes(pending).split(b'\t', 3)
                if len(parts) >= 3:
                    key = parts[2].decode('ascii', 'replace')
                    if key in needed:
                        seen.add(key)
        try:
            remaining = max(0.1, timeout - (time.monotonic() - start))
            proc.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            raise Unavailable('REGISTRY_TIMEOUT') from None
        if proc.returncode != 0:
            raise Unavailable('REGISTRY_COMMAND_FAILED')
        if 'frame.number' not in seen:
            raise Unavailable('REGISTRY_FRAME_NUMBER_MISSING')
        return seen
    except OSError:
        raise Unavailable('REGISTRY_READ_FAILED') from None
    finally:
        selector.close()
        if proc is not None:
            if proc.poll() is None:
                proc.kill()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                pass
            if proc.stdout is not None:
                proc.stdout.close()


def read_capture():
    if (PCAP.is_symlink() or not PCAP.is_file() or
        not stat.S_ISREG(PCAP.stat().st_mode) or
        not (24 <= PCAP.stat().st_size <= LIMIT_PCAP)):
        raise Unavailable('CAPTURE_MISSING_OR_INVALID')
    registry = scan_registry()
    # Skip unsupported fields instead of supplying unknown -e arguments.
    selected = [f for f in ALL_FIELDS if f in registry]
    frames = ' || '.join(f'frame.number == {i}' for pair in FRAMES.values() for i in pair)
    args = ['tshark', '-n', '-r', str(PCAP), '-Y', frames,
            '-T', 'fields', '-E', 'occurrence=a', '-E', 'aggregator=,']
    for f in selected:
        args += ['-e', f]
    try:
        raw = bounded_run(args, timeout=30, limit=MAX_OUTPUT)
    except Unavailable:
        raise Unavailable('CAPTURE_TSHARK_FIELDS_FAILED') from None
    rows = {}
    for line in raw.decode('utf-8', errors='replace').splitlines():
        values = line.split('\t')
        if len(values) != len(selected):
            raise Unavailable('CAPTURE_FIELDS_COLUMN_MISMATCH')
        record = dict(zip(selected, values))
        text = record['frame.number']
        if not text.isdigit():
            raise Unavailable('CAPTURE_FRAME_NUMBER_INVALID')
        number = int(text)
        if number in rows or number not in (117, 121, 135, 140):
            raise Unavailable('CAPTURE_UNEXPECTED_OR_DUPLICATE_FRAME')
        rows[number] = record
    return registry, rows


def field_state(record, available, key):
    if key not in available:
        return 'FIELD_UNAVAILABLE_IN_THIS_TSHARK'
    return 'PRESENT' if record.get(key) else 'NOT_OBSERVED_IN_DECODE'


def transaction_agreement(request, response, available):
    key = 'f1ap.TransactionID'
    if key not in available:
        return 'FIELD_UNAVAILABLE_IN_THIS_TSHARK'
    a, b = request.get(key, ''), response.get(key, '')
    if not re.fullmatch(r'[0-9]{1,10}', a) or not re.fullmatch(r'[0-9]{1,10}', b):
        return 'NOT_UNIQUELY_DECODED'
    return 'MATCH' if a == b else 'MISMATCH'


def audit(available, rows):
    report = {
        'schema': 'l3-r40-historical-selected-ie-audit-v7',
        'source': 'HISTORICAL_LOCAL_PCAP_ONLY',
        'governance': 'READ_ONLY_OFFLINE',
        'captures_started': 0, 'journal_writes': 0, 'kubernetes_mutations': 0,
        'recovery_executor': 'DISABLED',
        'association_authenticated': False, 'protocol_setup_authenticated': False,
        'current_workload_identity_bound': False,
        'protocols': {},
    }
    for protocol, (rn, sn) in FRAMES.items():
        request, response = rows.get(rn), rows.get(sn)
        outcome = {'request_frame': rn, 'response_frame': sn,
                   'request_available': request is not None,
                   'response_available': response is not None,
                   'selected_ie_observation_only': True,
                   'procedure_authenticated': False}
        if request is None or response is None:
            outcome['state'] = 'SETUP_FRAME_MISSING'
            report['protocols'][protocol] = outcome
            continue
        pdu, code, expected = EXPECTED_PDUS[protocol]
        outcome['dissector_procedure_fields_consistent'] = (
            pdu in available and code in available and
            request.get(pdu) == '0' and response.get(pdu) == '1' and
            request.get(code) == expected and response.get(code) == expected)
        outcome['selected_ie'] = {
            side: {name: field_state(record, available, field)
                   for name, field in IE_FIELDS[protocol][side].items()}
            for side, record in (('request', request), ('response', response))
        }
        if protocol == 'F1AP':
            outcome['transaction_id'] = transaction_agreement(request, response, available)
            outcome['additional_ie_observations'] = {
                name: {
                    'request': field_state(request, available, field),
                    'response': field_state(response, available, field)}
                for name, field in OPTIONAL_FIELDS['F1AP'].items()
            }
        values = [v for sides in outcome['selected_ie'].values() for v in sides.values()]
        outcome['state'] = (
            'SELECTED_IE_FIELDS_PRESENT_HISTORICAL_NOT_PROOF'
            if outcome['dissector_procedure_fields_consistent'] and
               all(v == 'PRESENT' for v in values) and
               (protocol != 'F1AP' or outcome['transaction_id'] == 'MATCH')
            else 'SELECTED_IE_CHECK_INCOMPLETE_OR_UNMATCHED')
        report['protocols'][protocol] = outcome
    report['note'] = ('Selected field visibility is not validation of IE values, '\
                      'ASN.1 constraints, independent association identity, or current 3GPP procedure.')
    return report


class Tests(unittest.TestCase):
    @staticmethod
    def populated():
        available = set(ALL_FIELDS)
        rows = {n: {f: '' for f in ALL_FIELDS} for n in (117,121,135,140)}
        for n in rows:
            rows[n]['frame.number'] = str(n)
        for proto,(rn,sn) in FRAMES.items():
            pdu, code, expected = EXPECTED_PDUS[proto]
            rows[rn][pdu], rows[sn][pdu] = '0','1'
            rows[rn][code] = rows[sn][code] = expected
            for side,num in (('request',rn),('response',sn)):
                for f in IE_FIELDS[proto][side].values():
                    rows[num][f] = '1'
        rows[135]['f1ap.TransactionID'] = '42'
        rows[140]['f1ap.TransactionID'] = '42'
        return available,rows

    def test_populated(self):
        x=audit(*self.populated())
        for v in x['protocols'].values():
            self.assertEqual(v['state'],'SELECTED_IE_FIELDS_PRESENT_HISTORICAL_NOT_PROOF')
            self.assertFalse(v['procedure_authenticated'])
    def test_f1_transaction_id_match(self):
        a,b=self.populated();self.assertEqual(audit(a,b)['protocols']['F1AP']['transaction_id'],'MATCH')
    def test_f1_transaction_id_mismatch(self):
        a,b=self.populated();b[140]['f1ap.TransactionID']='43'
        self.assertEqual(audit(a,b)['protocols']['F1AP']['state'],'SELECTED_IE_CHECK_INCOMPLETE_OR_UNMATCHED')
    def test_f1_transaction_multi_occurrence(self):
        a,b=self.populated();b[140]['f1ap.TransactionID']='42,43'
        self.assertEqual(audit(a,b)['protocols']['F1AP']['transaction_id'],'NOT_UNIQUELY_DECODED')
    def test_dissector_field_missing(self):
        a,b=self.populated();a.remove('ngap.AMFName')
        self.assertEqual(audit(a,b)['protocols']['NGAP']['selected_ie']['response']['AMFName'],
                         'FIELD_UNAVAILABLE_IN_THIS_TSHARK')
    def test_field_absent(self):
        a,b=self.populated();b[117]['ngap.SupportedTAList']=''
        self.assertEqual(audit(a,b)['protocols']['NGAP']['selected_ie']['request']['SupportedTAList'],
                         'NOT_OBSERVED_IN_DECODE')
    def test_missing_frame(self):
        a,b=self.populated();b.pop(121)
        self.assertEqual(audit(a,b)['protocols']['NGAP']['state'],'SETUP_FRAME_MISSING')
    def test_wrong_pdu(self):
        a,b=self.populated();b[140]['f1ap.F1AP_PDU']='2'
        self.assertFalse(audit(a,b)['protocols']['F1AP']['dissector_procedure_fields_consistent'])
    def test_no_raw_ie_values(self):
        a,b=self.populated()
        b[117]['ngap.GlobalRANNodeID']='secret-identity'
        v=json.dumps(audit(a,b))
        self.assertNotIn('secret-identity',v)
        self.assertNotIn('42',v)
    def test_registry(self):
        raw=b'F\tTransactionID\tf1ap.TransactionID\tFT_UINT32\nF\tFrame Number\tframe.number\tFT_FRAMENUM\n'
        self.assertEqual(parse_registry(raw),{'frame.number','f1ap.TransactionID'})
    def test_values_do_not_leak_when_mismatch(self):
        a,b=self.populated();b[140]['f1ap.TransactionID']='998877'
        self.assertNotIn('998877',json.dumps(audit(a,b)))
    def test_no_mutation(self):
        a,b=self.populated();before=json.dumps(b,sort_keys=True)
        audit(a,b)
        self.assertEqual(before,json.dumps(b,sort_keys=True))
    def test_unavailable_field(self):
        self.assertEqual(field_state({},set(),'ngap.AMFName'),'FIELD_UNAVAILABLE_IN_THIS_TSHARK')

    def test_streamed_registry_over_16mib_and_allowlist_only(self):
        # v6's 16 MiB output limit rejected a legitimate large registry.
        script = (
            'import sys; w=sys.stdout.buffer.write; '
            'w(bytes([70,9])+b"Frame Number"+bytes([9])+b"frame.number"+bytes([9])+b"FT_FRAMENUM"+bytes([10])); '
            'w((bytes([85,9])+b"x"*2040+bytes([10]))*9000); '
            'w(bytes([70,9])+b"TransactionID"+bytes([9])+b"f1ap.TransactionID"+bytes([9])+b"FT_UINT32"+bytes([10]))'
        )
        names = scan_registry(command=[sys.executable, '-c', script], timeout=12)
        self.assertEqual(names, {'frame.number', 'f1ap.TransactionID'})

    def test_registry_exit_nonzero_reports_stage_only(self):
        with self.assertRaisesRegex(Unavailable, '^REGISTRY_COMMAND_FAILED$'):
            scan_registry(command=[sys.executable, '-c', 'import sys;sys.exit(3)'])

    def test_registry_timeout_is_bounded(self):
        with self.assertRaisesRegex(Unavailable, '^REGISTRY_TIMEOUT$'):
            scan_registry(command=[sys.executable, '-c', 'import time;time.sleep(5)'], timeout=0.04)

    def test_registry_rejects_overlong_line(self):
        cmd=[sys.executable, '-c', 'import sys;sys.stdout.buffer.write(b"x"*70000+bytes([10]))']
        with self.assertRaisesRegex(Unavailable, '^REGISTRY_LINE_LIMIT$'):
            scan_registry(command=cmd)

    def test_read_capture_skips_unsupported_fields_and_preserves_column_order(self):
        with tempfile.TemporaryDirectory() as td:
            fake=Path(td)/'readonly_fixture.pcap';fake.write_bytes(b'pcap fixture placeholder'*2)
            fields={'frame.number','f1ap.F1AP_PDU','f1ap.procedureCode'}
            payload=(b'117\t\t\n121\t\t\n135\t0\t1\n140\t1\t1\n')
            with mock.patch.dict(globals(), {'PCAP':fake}):
                with mock.patch(__name__+'.scan_registry',return_value=fields):
                    with mock.patch(__name__+'.bounded_run',return_value=payload) as run:
                        available, rows=read_capture()
            self.assertEqual(available,fields)
            self.assertEqual(rows[135]['f1ap.F1AP_PDU'],'0')
            cmd=run.call_args.args[0]
            self.assertNotIn('ngap.AMFName',cmd)
            self.assertEqual([cmd[i+1] for i,x in enumerate(cmd[:-1]) if x=='-e'],
                             [x for x in ALL_FIELDS if x in fields])

    def test_capture_process_failure_has_distinct_stage(self):
        with tempfile.TemporaryDirectory() as td:
            fake=Path(td)/'readonly_fixture.pcap';fake.write_bytes(b'a'*64)
            with mock.patch.dict(globals(), {'PCAP':fake}):
                with mock.patch(__name__+'.scan_registry',return_value={'frame.number'}):
                    with mock.patch(__name__+'.bounded_run',side_effect=Unavailable('private')):
                        with self.assertRaisesRegex(Unavailable,'^CAPTURE_TSHARK_FIELDS_FAILED$'):
                            read_capture()

    def test_end_to_end_fake_tshark_selected_ie_audit(self):
        # Exercises subprocess paths with a synthetic TShark executable, no PCAP reads.
        available, examples = self.populated()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_pcap = root/'synthetic_fixture.pcap'
            fake_pcap.write_bytes(b'ONLY_TEST_FIXTURE_'*3)
            exe = root/'tshark'
            stub = (
                '#!/usr/bin/env python3\n'
                'import sys\n'
                'all_fields=' + repr(sorted(available)) + '\n'
                'rows=' + repr(examples) + '\n'
                'args=sys.argv[1:]\n'
                'if args[:2]==["-G","fields"]:\n'
                '  for f in all_fields: print("F\\tField\\t"+f+"\\tFT_STRING")\n'
                'else:\n'
                '  fields=[args[i+1] for i,x in enumerate(args[:-1]) if x=="-e"]\n'
                '  for n in (117,121,135,140):\n'
                '    print("\\t".join(rows[n].get(f,"") for f in fields))\n'
            )
            exe.write_text(stub)
            exe.chmod(0o700)
            with mock.patch.dict(globals(), {'PCAP': fake_pcap}):
                with mock.patch.dict(os.environ, {'PATH': str(root)+os.pathsep+os.environ.get('PATH','')}):
                    registry, rows = read_capture()
            report = audit(registry, rows)
            self.assertEqual(report['protocols']['F1AP']['transaction_id'],'MATCH')
            self.assertEqual(report['protocols']['NGAP']['state'],'SELECTED_IE_FIELDS_PRESENT_HISTORICAL_NOT_PROOF')
            self.assertFalse(report['protocol_setup_authenticated'])


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    group=parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--self-test',action='store_true')
    group.add_argument('--inspect-existing',action='store_true')
    args=parser.parse_args(argv)
    if args.self_test:
        result=unittest.TextTestRunner(verbosity=0).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests))
        if not result.wasSuccessful() or result.testsRun != 20:
            return 1
        print('L3_R40_V7_SELECTED_IE_SELF_TEST=PASS (20 cases); NO_REAL_PCAP_OR_NETWORK_ACCESS')
        return 0
    if Path.cwd().resolve() != REPO or not (REPO/'.git').is_dir():
        print('L3_R40_V7=BLOCKED: run from original Dell repository', file=sys.stderr)
        return 2
    try:
        available,rows=read_capture()
        print(json.dumps(audit(available,rows),sort_keys=True,indent=2,allow_nan=False))
        print('L3_R40_V7_HISTORICAL_SELECTED_IE_AUDIT=COMPLETE')
        return 0
    except Unavailable as error:
        # Only stable public stage labels, never stderr or sensitive field values.
        print('L3_R40_V7=BLOCKED: ' + str(error),file=sys.stderr)
        return 2
    except (OSError, UnicodeError, ValueError, KeyError, TypeError):
        print('L3_R40_V7=BLOCKED: UNEXPECTED_BOUNDED_EXTRACTION_ERROR',file=sys.stderr)
        return 2


if __name__=='__main__':
    raise SystemExit(main())
