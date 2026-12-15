import unittest
from unittest.mock import patch
from scripts.assurance import sctp_metadata_probe as p

IPS = {'cu': '10.244.0.139', 'du': '10.244.0.140', 'amf': '10.244.0.42'}


def row(src, dst, sport, dport, chunks, ppid, f1code='', ngcode=''):
    return '\t'.join(['1796269312.2', src, dst, str(sport), str(dport), str(chunks), str(ppid), f1code, ngcode])


class ProbeTests(unittest.TestCase):
    def test_preflight_checks_context_and_pod_names_only(self):
        calls=[]
        def fake(args):
            calls.append(args)
            if args[:3] == ['kubectl', 'config', 'current-context']:
                return p.CONTEXT
            return dict(zip(p.PODS.values(), IPS.values()))[args[3]]
        self.assertEqual(p.endpoints(fake), IPS)
        self.assertEqual(len(calls),4)
        self.assertTrue(all(x[:2]==['kubectl','get'] for x in calls[1:]))

    def test_wrong_context_fails_before_pod_reads(self):
        calls=[]
        def fake(args):
            calls.append(args)
            return 'bad'
        with self.assertRaises(RuntimeError):
            p.endpoints(fake)
        self.assertEqual(len(calls),1)

    def test_duplicate_ips_refused(self):
        def fake(args):
            if args[1] == 'config': return p.CONTEXT
            return '10.244.0.139'
        with self.assertRaises(RuntimeError):
            p.endpoints(fake)

    @patch('scripts.assurance.sctp_metadata_probe.shutil.which',return_value='/usr/bin/tshark')
    def test_bpf_only_two_ip_pairs(self,_):
        cmd=p.capture_command(IPS)
        expression=cmd[cmd.index('-f')+1]
        self.assertEqual(expression.count('host '),4)
        self.assertIn('10.244.0.139',expression)
        self.assertIn('10.244.0.140',expression)
        self.assertIn('10.244.0.42',expression)
        self.assertNotIn('-w',cmd)
        self.assertNotIn('-x',cmd)
        self.assertIn('duration:25',cmd)

    @patch('scripts.assurance.sctp_metadata_probe.shutil.which',return_value='/usr/bin/tshark')
    def test_bounded_args(self,_):
        for bad in (0,61,10.1,True):
            with self.assertRaises(ValueError):p.capture_command(IPS,duration=bad)
        for bad in (0,201,True):
            with self.assertRaises(ValueError):p.capture_command(IPS,max_packets=bad)

    def test_real_f1_ppid_metadata_but_not_setup(self):
        sample=row(IPS['du'],IPS['cu'],46779,38472,'0','62','10','')
        report=p.summarize([sample],IPS)
        self.assertEqual(report['counts']['f1_cleartext_application_ppid_frames'],1)
        self.assertFalse(report['protocol_setup_verified'])
        self.assertFalse(report['nas_registration_verified'])

    def test_real_ngap_ppid_metadata_not_registration(self):
        sample=row(IPS['cu'],IPS['amf'],50031,38412,'0','60','','21')
        report=p.summarize([sample],IPS)
        self.assertEqual(report['counts']['ngap_cleartext_application_ppid_frames'],1)
        self.assertFalse(report['nas_registration_verified'])

    def test_heartbeat_not_counted_as_application(self):
        sample=row(IPS['cu'],IPS['amf'],50031,38412,'4','')
        report=p.summarize([sample],IPS)
        self.assertEqual(report['counts']['ngap_heartbeat_frames'],1)
        self.assertEqual(report['procedure_code_counts_unverified']['ngap'],{})

    def test_amf_unavailable_not_claimed_from_no_packets(self):
        report=p.summarize([],IPS)
        self.assertEqual(report['frames_in_scope'],0)
        self.assertFalse(report['fault_confirmed'])

    def test_other_pods_rejected_even_if_sctp(self):
        sample=row('10.244.0.111',IPS['cu'],50031,38412,'0','60')
        report=p.summarize([sample],IPS)
        self.assertEqual(report['frames_in_scope'],0)
        self.assertEqual(report['rejected_or_unrecognized_rows'],1)

    def test_bad_rows_rejected_no_raw_retention(self):
        report=p.summarize(['SUPI imsi-001010000000000','x'*5000],IPS)
        self.assertEqual(report['rejected_or_unrecognized_rows'],2)
        self.assertNotIn('imsi-',str(report))

    def test_dtls_identified_not_decoded(self):
        sample=row(IPS['cu'],IPS['amf'],50031,38412,'0','66','','')
        report=p.summarize([sample],IPS)
        self.assertEqual(report['counts']['ngap_dtls_ppid_frames'],1)
        self.assertEqual(report['procedure_code_counts_unverified']['ngap'],{})

    def test_abort_is_not_qualified_recovery(self):
        sample=row(IPS['cu'],IPS['du'],38472,46779,'6','')
        report=p.summarize([sample],IPS)
        self.assertEqual(report['counts']['f1_abort_frames'],1)
        self.assertFalse(report['fault_confirmed'])
        self.assertEqual(report['autonomous_recovery'],'DISABLED')


if __name__ == '__main__':
    unittest.main()
