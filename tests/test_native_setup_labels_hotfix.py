"""Regression tests for Dell TShark field-name correction and capture diagnostics."""
import io
import json
import struct
import subprocess
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock
from scripts.assurance import native_setup_labels as mod

IPS = {'cu':'10.244.0.139', 'du':'10.244.0.140', 'amf':'10.244.0.42'}

class FieldCompatibilityTests(unittest.TestCase):
    def test_documented_sctp_data_tsn_field_used(self):
        self.assertIn('sctp.data_tsn', mod.FIELDS)
        self.assertNotIn('sctp.tsn', mod.FIELDS)

    def test_no_tshark_binary_rejected_before_validation(self):
        with mock.patch.object(mod.shutil,'which',return_value=None):
            with self.assertRaisesRegex(RuntimeError,'not installed'):
                mod.validate_tshark_fields()

    def test_validation_reads_only_synthetic_empty_pcap_via_stdin(self):
        fake = mock.Mock(returncode=0, stdout=b'', stderr=b'')
        with mock.patch.object(mod.shutil,'which',return_value='/usr/bin/tshark'), \
             mock.patch.object(mod.subprocess,'run',return_value=fake) as run:
            self.assertTrue(mod.validate_tshark_fields())
        args, kwargs=run.call_args
        self.assertEqual(args[0][:6],['/usr/bin/tshark','-n','-r','-','-T','fields'])
        self.assertEqual(kwargs['input'], struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
        self.assertEqual(len(kwargs['input']),24)
        self.assertNotIn('-i',args[0]); self.assertNotIn('sudo',args[0]); self.assertNotIn('-w',args[0])
        self.assertEqual(args[0].count('-e'),len(mod.FIELDS))
        self.assertIn('sctp.data_tsn',args[0])
        self.assertNotIn('sctp.tsn',args[0])
        self.assertEqual(kwargs['timeout'],12)

    def test_validation_errors_do_not_leak_tshark_stderr(self):
        leak=b'Raw private local path /home/someone/secret and SUPI 0123'
        with mock.patch.object(mod.shutil,'which',return_value='/usr/bin/tshark'), \
             mock.patch.object(mod.subprocess,'run',return_value=mock.Mock(returncode=1,stdout=b'',stderr=leak)):
            with self.assertRaises(RuntimeError) as raised:
                mod.validate_tshark_fields()
        self.assertNotIn('SUPI',str(raised.exception))
        self.assertNotIn('secret',str(raised.exception))

    def test_field_validation_timeout_fails_closed(self):
        with mock.patch.object(mod.shutil,'which',return_value='/usr/bin/tshark'), \
             mock.patch.object(mod.subprocess,'run',side_effect=subprocess.TimeoutExpired(cmd='tshark',timeout=12)):
            with self.assertRaisesRegex(RuntimeError,'validation unavailable'):
                mod.validate_tshark_fields()

    def test_failure_categories_allowlisted_without_raw_error(self):
        cases={
            b"tshark: Some fields aren't valid: sctp.tsn": 'INVALID_FIELD_NAME',
            b'Permission denied /home/some-secret': 'CAPTURE_PERMISSION_DENIED',
            b'there is no device named any': 'CAPTURE_INTERFACE_UNAVAILABLE',
            b'private data SUPI': 'CAPTURE_COMMAND_FAILED',
        }
        for stderr, code in cases.items():
            with self.subTest(stderr=stderr):
                self.assertEqual(mod._capture_error_category(mock.Mock(returncode=1,stdout=b'',stderr=stderr)),code)
        self.assertEqual(mod._capture_error_category(mock.Mock(returncode=0,stdout=b'',stderr=b'')),'OK')
        self.assertEqual(mod._capture_error_category(mock.Mock(returncode=0,stdout=b'A'*(mod.MAX_STDOUT+1),stderr=b'')),'BOUNDED_OUTPUT_EXCEEDED')

    def test_validate_fields_mode_uses_no_capture_and_no_privileges(self):
        with mock.patch.object(mod.probe,'endpoints',return_value=IPS), \
             mock.patch.object(mod.os,'geteuid',return_value=1000), \
             mock.patch.object(mod.shutil,'which',return_value='/usr/bin/tshark'), \
             mock.patch.object(mod.subprocess,'run',return_value=mock.Mock(returncode=0,stdout=b'',stderr=b'')) as run:
            capture=io.StringIO()
            with redirect_stdout(capture):
                status=mod.main(['--validate-fields'])
        self.assertEqual(status,0)
        data=json.loads(capture.getvalue())
        self.assertEqual(data['status'],'TSHARK_FIELDS_VALID')
        self.assertFalse(data['capture_attempted'])
        self.assertEqual(data['checked_field_count'],len(mod.FIELDS))
        self.assertEqual(run.call_count,1)
        self.assertNotIn('-i',run.call_args.args[0])

    def test_existing_preflight_is_honest_about_fields(self):
        with mock.patch.object(mod.probe,'endpoints',return_value=IPS), \
             mock.patch.object(mod.os,'geteuid',return_value=1000), \
             mock.patch.object(mod.shutil,'which',return_value='/usr/bin/tshark'), \
             mock.patch.object(mod.subprocess,'run',side_effect=AssertionError('must not invoke')):
            capture=io.StringIO()
            with redirect_stdout(capture):
                self.assertEqual(mod.main(['--preflight']),0)
        self.assertIs(json.loads(capture.getvalue())['local_tshark_fields_validated'],False)

    def test_actual_capture_command_uses_correct_field(self):
        with mock.patch.object(mod.shutil,'which',return_value='/usr/bin/tshark'):
            argv=mod.capture_command(IPS,duration=25,packets=150,sudo=True)
        self.assertIn('sctp.data_tsn',argv)
        self.assertNotIn('sctp.tsn',argv)
        self.assertEqual(argv[:2],['sudo','-n'])
        self.assertNotIn('-w',argv)

    def test_capture_is_never_started_if_validation_fails(self):
        with mock.patch.object(mod.probe,'endpoints',return_value=IPS), \
             mock.patch.object(mod.os,'geteuid',return_value=1000), \
             mock.patch.object(mod.shutil,'which',return_value='/usr/bin/tshark'), \
             mock.patch.object(mod,'validate_tshark_fields',side_effect=RuntimeError('fields invalid')), \
             mock.patch.object(mod.subprocess,'run',side_effect=AssertionError('capture occurred')):
            err=io.StringIO()
            with redirect_stderr(err):
                status=mod.main(['--capture','--sudo-capture'])
        self.assertEqual(status,2)
        self.assertIn('fields invalid',err.getvalue())

    def test_successful_capture_does_not_inject_fault(self):
        proc=mock.Mock(returncode=0,stdout=b'',stderr=b'')
        with mock.patch.object(mod.probe,'endpoints',return_value=IPS), \
             mock.patch.object(mod.os,'geteuid',return_value=1000), \
             mock.patch.object(mod.shutil,'which',return_value='/usr/bin/tshark'), \
             mock.patch.object(mod,'validate_tshark_fields',return_value=True), \
             mock.patch.object(mod.subprocess,'run',return_value=proc), \
             mock.patch.object(mod,'_new_report',return_value='/repo/evidence/mock.json'):
            out=io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(mod.main(['--capture','--sudo-capture']),0)
        body=json.loads(out.getvalue())
        self.assertEqual(body['status'],'NO_SETUP_MARKERS_NOT_A_FAULT')
        self.assertEqual(body['confirmed_faults'],0)
        self.assertEqual(body['live_mutations'],0)

if __name__=='__main__': unittest.main()
