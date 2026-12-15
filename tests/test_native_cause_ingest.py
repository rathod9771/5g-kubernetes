"""Offline fail-closed tests for hybrid live decoded cause ingestion."""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

from scripts.assurance import native_cause_ingest as mod
from scripts.assurance.research_faults import _fixture_bundle

IPS={'cu':'10.244.0.139','du':'10.244.0.140','amf':'10.244.0.42'}

def make_row(proto='F1AP', group='radioNetwork', value=17, *, tsn='100', at='2000000000.0',
             marker='1', source=None, destination=None, ppid=None, add=None):
    d={field:'' for field in mod.FIELDS}
    d['frame.time_epoch']=at
    if proto=='F1AP':
        d.update({'ip.src':IPS['cu'],'ip.dst':IPS['du'],
                  'sctp.srcport':'38472','sctp.dstport':'46779',
                  'sctp.data_payload_proto_id':'62',
                  'f1ap.F1SetupFailure_element':marker,
                  'f1ap.Cause':'0', 'f1ap.'+group:str(value)})
    else:
        d.update({'ip.src':IPS['amf'],'ip.dst':IPS['cu'],
                  'sctp.srcport':'38412','sctp.dstport':'50031',
                  'sctp.data_payload_proto_id':'60',
                  'ngap.NGSetupFailure_element':marker,
                  'ngap.Cause':'4', 'ngap.'+group:str(value)})
    d['sctp.data_tsn']=tsn
    if source is not None: d['ip.src']=source
    if destination is not None: d['ip.dst']=destination
    if ppid is not None: d['sctp.data_payload_proto_id']=ppid
    if add:d.update(add)
    return '\t'.join(d[f] for f in mod.FIELDS)

class NativeCauseIngestTests(unittest.TestCase):
    def test_enum_mappings_are_allowlisted_and_have_complete_standard_context(self):
        for (proto,group,code),name in mod.ENUM_TO_CAUSE.items():
            case=mod._cause_record(proto,group,code)
            self.assertEqual(case['cause'],name)
            self.assertEqual(mod.classify_case(case)['mapping'],'STANDARD_3GPP_CAUSE')
        self.assertEqual(len(mod.ENUM_TO_CAUSE),11)

    def test_f1_plmn_cause_to_hybrid(self):
        result=mod.parse_rows([make_row()],IPS)
        self.assertEqual(result['mapped_cause_counts']['F1AP'],{'PLMN_NOT_SERVED_BY_CU':1})
        self.assertEqual(result['cause_records'][0]['cause'],'plmn-not-served-by-the-gnb-cu')
        self.assertFalse(result['native_root_cause_proven'])

    def test_ngap_unknown_plmn(self):
        result=mod.parse_rows([make_row('NGAP','misc',4)],IPS)
        self.assertEqual(result['mapped_cause_counts']['NGAP'],{'UNKNOWN_PLMN_OR_SNPN':1})

    def test_f1_cell_not_available(self):
        self.assertIn('CELL_NOT_AVAILABLE',mod.parse_rows([make_row(value=11)],IPS)['mapped_cause_counts']['F1AP'])

    def test_ngap_overload(self):
        self.assertIn('CONTROL_PROCESSING_OVERLOAD',mod.parse_rows([make_row('NGAP','misc',0)],IPS)['mapped_cause_counts']['NGAP'])

    def test_ngap_transport_resource_unavailable(self):
        self.assertIn('TRANSPORT_RESOURCE_UNAVAILABLE',mod.parse_rows([make_row('NGAP','transport',0)],IPS)['mapped_cause_counts']['NGAP'])

    def test_unsupported_enum_is_unmapped_not_invented(self):
        result=mod.parse_rows([make_row('NGAP','misc',250)],IPS)
        self.assertEqual(result['counts']['unmapped_enum_values'],1)
        self.assertFalse(result['cause_records'])
        self.assertEqual(result['mapped_cause_counts']['NGAP'],{})

    def test_heartbeats_not_failure(self):
        result=mod.parse_rows([make_row(marker='',ppid='')],IPS)
        self.assertFalse(result['cause_records'])
        self.assertEqual(result['counts']['out_of_scope_or_non_failure_frames'],1)

    def test_wrong_direction_refused(self):
        result=mod.parse_rows([make_row(source=IPS['du'],destination=IPS['cu'])],IPS)
        self.assertFalse(result['cause_records'])

    def test_wrong_association_port_refused(self):
        row=make_row(add={'sctp.srcport':'9999','sctp.dstport':'8888'})
        self.assertFalse(mod.parse_rows([row],IPS)['cause_records'])

    def test_wrong_ppid_refused(self):
        self.assertFalse(mod.parse_rows([make_row(ppid='60')],IPS)['cause_records'])

    def test_both_failure_markers_ambiguous(self):
        result=mod.parse_rows([make_row(add={'ngap.NGSetupFailure_element':'1'})],IPS)
        self.assertEqual(result['counts']['frames_without_single_expected_failure_marker'],1)

    def test_missing_tsn_ambiguous(self):
        result=mod.parse_rows([make_row(tsn='')],IPS)
        self.assertEqual(result['counts']['missing_or_ambiguous_cause_ie'],1)

    def test_multi_cause_group_rejected(self):
        result=mod.parse_rows([make_row(add={'f1ap.misc':'0'})],IPS)
        self.assertEqual(result['counts']['missing_or_ambiguous_cause_ie'],1)

    def test_multi_enum_value_rejected(self):
        result=mod.parse_rows([make_row(add={'f1ap.radioNetwork':'17,11'})],IPS)
        self.assertEqual(result['counts']['missing_or_ambiguous_cause_ie'],1)

    def test_non_numeric_enum_rejected(self):
        result=mod.parse_rows([make_row(add={'f1ap.radioNetwork':'user-123-secret'})],IPS)
        self.assertFalse(result['cause_records'])
        self.assertNotIn('secret',json.dumps(result))

    def test_dedup_sctp_retransmissions(self):
        result=mod.parse_rows([make_row(),make_row()],IPS)
        self.assertEqual(result['mapped_cause_counts']['F1AP'],{'PLMN_NOT_SERVED_BY_CU':1})
        self.assertEqual(result['counts']['duplicates_ignored'],1)

    def test_invalid_rows_never_retained(self):
        row='supi=imsi-123456789012345\t'+'x'*3000
        result=mod.parse_rows([row],IPS)
        self.assertEqual(result['counts']['invalid_or_ambiguous_rows'],1)
        self.assertNotIn('imsi',json.dumps(result))

    def test_reject_out_of_range_epoch(self):
        self.assertFalse(mod.parse_rows([make_row(at='9999.0')],IPS)['cause_records'])

    def test_reject_stale_capture_frame(self):
        result=mod.parse_rows([make_row(at='2000000000')],IPS,time_bounds=(2000001000,2000001100))
        self.assertEqual(result['counts']['stale_or_future_frames_rejected'],1)

    def test_reject_unknown_targets(self):
        with self.assertRaises(mod.CauseIngestError):
            mod.parse_rows([],{'cu':IPS['cu'],'du':IPS['cu'],'amf':IPS['amf']})

    def test_reject_unbounded_lines(self):
        with self.assertRaises(mod.CauseIngestError):
            mod.parse_rows(['']*501,IPS)

    def test_capture_command_only_fixed_pairs(self):
        with mock.patch.object(mod.probe.shutil,'which',return_value='/usr/bin/tshark'):
            cmd=mod.capture_command(IPS,seconds=25,packets=150,sudo=True)
        self.assertEqual(cmd[:3],['sudo','-n','/usr/bin/tshark'])
        bpf=cmd[cmd.index('-f')+1]
        self.assertIn(IPS['cu'],bpf)
        self.assertIn(IPS['du'],bpf)
        self.assertIn(IPS['amf'],bpf)
        self.assertIn('ip proto 132',bpf)
        self.assertNotIn('kubectl',cmd)
        self.assertNotIn('write',cmd)
        self.assertNotIn('pcap',cmd)
        self.assertIn('f1ap.radioNetwork',cmd)
        self.assertIn('ngap.misc',cmd)

    def test_exclusive_offline_case_fields(self):
        with self.assertRaises(mod.CauseIngestError):
            mod._record_to_case({'protocol':'NAS_5GMM','message':'REGISTRATION_REJECT','cause':11,'imsi':'123'})

    def test_nas_not_mixed_with_numeric_f1_group(self):
        with self.assertRaises(mod.CauseIngestError):
            mod._record_to_case({'protocol':'NAS_5GMM','message':'REGISTRATION_REJECT','cause':11,'cause_group':'misc'})

    def test_offline_file_combines_with_untrusted_nas_cause(self):
        document={'schema':1,'mode':'OFFLINE_UNTRUSTED_CAUSE_RECORDS',
                  'evidence':_fixture_bundle('ue_registration_failure'),
                  'records':[{'protocol':'NAS_5GMM','message':'REGISTRATION_REJECT','cause':11}]}
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'input.json';p.write_text(json.dumps(document))
            with mock.patch.object(mod.time,'time',return_value=2_000_000_000.):
                result=mod.offline_file(p)
        self.assertEqual(result['input_record_count'],1)
        ue=next(x for x in result['hybrid_diagnosis']['scenarios'] if x['scenario']=='ue_registration_failure')
        self.assertEqual(ue['3gpp_standardized_context'][0]['cause_label'],'PLMN_NOT_ALLOWED')
        self.assertFalse(ue['primary_root_cause_proven'])
        self.assertEqual(result['live_mutations'],0)

    def test_offline_file_rejects_sensitive_extra_keys(self):
        document={'schema':1,'mode':'OFFLINE_UNTRUSTED_CAUSE_RECORDS',
                  'evidence':_fixture_bundle('ue_registration_failure'),
                  'records':[{'protocol':'NAS_5GMM','message':'REGISTRATION_REJECT','cause':11,'supi':'secret'}]}
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'input.json';p.write_text(json.dumps(document))
            with self.assertRaises(mod.CauseIngestError):
                mod.offline_file(p)

    def test_live_capture_updates_hybrid_without_alarm(self):
        sample=make_row('NGAP','misc',4)
        proc=subprocess.CompletedProcess(args=[],returncode=0,stdout=(sample+'\n').encode(),stderr=b'')
        with mock.patch.object(mod.probe,'endpoints',return_value=IPS),\
             mock.patch.object(mod,'validate_fields',return_value=True),\
             mock.patch.object(mod.probe.shutil,'which',return_value='/usr/bin/tshark'):
            result=mod.live_once(seconds=25,packets=150,collector=lambda:{
                'live_mutations':0,'evidence':_fixture_bundle('ngap_loss')},
                runner=lambda *args,**kwargs:proc,clock=lambda:2_000_000_000.)
        self.assertEqual(result['cause_observations']['mapped_cause_counts']['NGAP'],{'UNKNOWN_PLMN_OR_SNPN':1})
        ngap=next(s for s in result['hybrid_diagnosis']['scenarios'] if s['scenario']=='ngap_loss')
        self.assertEqual(ngap['3gpp_standardized_context'][0]['cause_label'],'UNKNOWN_PLMN_OR_SNPN')
        self.assertFalse(ngap['primary_root_cause_proven'])
        self.assertEqual(result['autonomous_recovery'],'DISABLED')

    def test_no_packets_is_not_fault(self):
        proc=subprocess.CompletedProcess(args=[],returncode=0,stdout=b'',stderr=b'')
        with mock.patch.object(mod.probe,'endpoints',return_value=IPS),\
             mock.patch.object(mod,'validate_fields',return_value=True),\
             mock.patch.object(mod.probe.shutil,'which',return_value='/usr/bin/tshark'):
            result=mod.live_once(seconds=25,packets=150,collector=lambda:{
                'live_mutations':0,'evidence':_fixture_bundle('ngap_loss')},
                runner=lambda *args,**kwargs:proc,clock=lambda:2_000_000_000.)
        self.assertEqual(result['cause_observations']['mapped_cause_counts']['F1AP'],{})
        self.assertFalse(result['source_authenticated'])

    def test_capture_permission_failure_no_alarm(self):
        proc=subprocess.CompletedProcess(args=[],returncode=1,stdout=b'',stderr=b'permission denied secret')
        with mock.patch.object(mod.probe,'endpoints',return_value=IPS),\
             mock.patch.object(mod,'validate_fields',return_value=True),\
             mock.patch.object(mod.probe.shutil,'which',return_value='/usr/bin/tshark'):
            with self.assertRaises(mod.CauseIngestError) as ctx:
                mod.live_once(collector=lambda:None,runner=lambda *args,**kwargs:proc,clock=lambda:2_000_000_000.)
        self.assertNotIn('secret',str(ctx.exception))

    def test_wrong_live_observer_refused(self):
        proc=subprocess.CompletedProcess(args=[],returncode=0,stdout=b'',stderr=b'')
        with mock.patch.object(mod.probe,'endpoints',return_value=IPS),\
             mock.patch.object(mod,'validate_fields',return_value=True),\
             mock.patch.object(mod.probe.shutil,'which',return_value='/usr/bin/tshark'):
            with self.assertRaises(mod.CauseIngestError):
                mod.live_once(collector=lambda:{'live_mutations':1},
                              runner=lambda *args,**kwargs:proc,clock=lambda:2_000_000_000.)

    def test_validate_fields_uses_synthetic_empty_pcap_only(self):
        proc=subprocess.CompletedProcess(args=[],returncode=0,stdout=b'',stderr=b'')
        def fake(argv,**kwargs):
            self.assertEqual(argv[0],'/usr/bin/tshark')
            self.assertEqual(len(kwargs['input']),24)
            self.assertEqual(argv[argv.index('-r')+1],'-')
            return proc
        with mock.patch.object(mod.shutil,'which',return_value='/usr/bin/tshark'),\
             mock.patch.object(mod.subprocess,'run',side_effect=fake):
            r=mod.validate_fields()
        self.assertEqual(r['fields_checked'],len(mod.FIELDS))
        self.assertFalse(r['capture_attempted'])

    def test_tshark_field_rejection_is_explicit_and_private(self):
        proc=subprocess.CompletedProcess(args=[],returncode=2,stdout=b'',stderr=b'private hostname')
        with mock.patch.object(mod.shutil,'which',return_value='/usr/bin/tshark'),\
             mock.patch.object(mod.subprocess,'run',return_value=proc):
            with self.assertRaises(mod.CauseIngestError) as ctx:
                mod.validate_fields()
        self.assertNotIn('hostname',str(ctx.exception))

    def test_fixture_has_no_live_claims(self):
        demo=mod.fixture_demo()
        self.assertEqual(demo['live_mutations'],0)
        self.assertEqual(demo['live_faults_qualified'],0)
        self.assertEqual(demo['autonomous_recovery'],'DISABLED')

if __name__=='__main__':unittest.main()
