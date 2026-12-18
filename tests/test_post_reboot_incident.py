"""Read-only post-reboot correlation: tested with real-time and negative examples."""
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

from scripts.assurance import post_reboot_incident as m

BOOT = '2026-12-03T07:54:27+00:00'

def item(role, at, exit_code, reason='Error', count=2, ready=True):
    return {'pod_role':role,'currently_ready':ready,'restart_count':count,
            'last_termination_reason':reason,'last_exit_code':exit_code,
            'last_terminated_utc':at}

def actual():
    return {'schema':1,'node':m.NODE,'namespace':m.NAMESPACE,'boot_at_utc':BOOT,
            'roles':{'cu':item('cu','2026-12-03T07:55:04Z',110),
                     'du':item('du','2026-12-03T07:55:07Z',110),
                     'amf':item('amf','2026-12-03T07:54:34Z',255,'Unknown',count=1)}}

def projection():
    return ('cran-srsran-cu-6ff9d8c869-v4j6h\tprecision-3680\tcu|true|2|Error|110|2026-12-03T07:55:04Z;\n'
            'cran-srsran-du-75d7ccb78b-6flrs\tprecision-3680\tdu|true|2|Error|110|2026-12-03T07:55:07Z;\n'
            'open5gs-0089280954-amf-f8594f554-78wfs\tprecision-3680\tistio-proxy|true|1|Unknown|255|2026-12-03T07:54:34Z;open5gs-0089280954-amf|true|1|Unknown|255|2026-12-03T07:54:34Z;\n')

class HistoricalIncidentTests(unittest.TestCase):
    def test_actual_post_boot_record_classification(self):
        r=m.assess(actual())
        self.assertEqual(r['incident_classification'],'MULTI_COMPONENT_POST_BOOT_TERMINATION_CLUSTER')
        self.assertEqual(r['temporally_associated_roles'],['cu','du','amf'])
    def test_actual_delta(self):
        r=m.assess(actual())
        self.assertEqual(r['scenario_assessments']['amf']['seconds_after_boot'],7)
        self.assertEqual(r['scenario_assessments']['cu']['seconds_after_boot'],37)
        self.assertEqual(r['scenario_assessments']['du']['seconds_after_boot'],40)
    def test_no_root_cause_claim(self):
        r=m.assess(actual())
        self.assertEqual(r['host_reboot_cause'],'UNKNOWN')
        self.assertFalse(r['real_5g_fault_root_cause_qualified'])
        self.assertEqual(r['causality'],'TEMPORAL_ASSOCIATION_ONLY_NOT_PROVEN')
    def test_no_exit_110_timeout_assumption(self):
        r=m.assess(actual())
        self.assertEqual(r['scenario_assessments']['cu']['exit_cause'], 'UNKNOWN_NOT_INTERPRETED_FROM_EXIT_CODE')
    def test_history_does_not_trigger_new_alarm(self):
        r=m.assess(actual())
        self.assertEqual(r['autonomous_recovery'],'DISABLED')
        self.assertEqual(r['live_mutations'],0)
        self.assertFalse(r['scenario_assessments']['amf']['qualified_live_5g_fault'])
    def test_missing_role_unknown(self):
        p=actual();p['roles'].pop('amf');r=m.assess(p)
        self.assertEqual(r['recovery_observation'],'NOT_ALL_COMPONENTS_VERIFIED_READY')
        self.assertEqual(r['scenario_assessments']['amf']['status'],'UNKNOWN_MISSING_ROLE_EVIDENCE')
    def test_no_restart_not_fault(self):
        p=actual();p['roles']={a:dict(item, last_terminated_utc=None,last_exit_code=None,last_termination_reason=None,restart_count=0) for a,item in p['roles'].items()}
        r=m.assess(p);self.assertFalse(r['shared_host_event_candidate'])
    def test_preboot_events_not_grouped(self):
        p=actual();p['roles']['du']['last_terminated_utc']='2026-12-02T07:00:00Z';p['roles']['cu']['last_terminated_utc']='2026-12-02T07:00:00Z'
        self.assertEqual(m.assess(p)['incident_classification'],'SINGLE_COMPONENT_POST_BOOT_TERMINATION')
    def test_old_afterboot_events_not_grouped(self):
        p=actual();p['roles']['cu']['last_terminated_utc']='2026-12-03T09:00:00Z';p['roles']['du']['last_terminated_utc']='2026-12-03T09:00:00Z'
        self.assertEqual(m.assess(p)['incident_classification'],'SINGLE_COMPONENT_POST_BOOT_TERMINATION')
    def test_invalid_ready_fails_closed(self):
        p=actual();p['roles']['cu']['currently_ready']='true'
        self.assertEqual(m.assess(p)['scenario_assessments']['cu']['status'],'UNKNOWN_INVALID_ROLE_EVIDENCE')
    def test_refuses_wrong_scope(self):
        p=actual();p['namespace']='osm'
        with self.assertRaises(ValueError):m.assess(p)
    def test_refuses_naive_boot(self):
        p=actual();p['boot_at_utc']='2026-12-03T07:54:27'
        with self.assertRaises(ValueError):m.assess(p)
    def test_parse_iso_utc(self):
        self.assertEqual(m.parse_time('2026-12-03T07:54:34Z').isoformat(),'2026-12-03T07:54:34+00:00')
    def test_parse_pod_projection_with_sidecar(self):
        p=m.parse_projection(projection())
        self.assertEqual(p['amf']['restart_count'],1)
        self.assertEqual(p['cu']['last_exit_code'],110)
    def test_duplicate_cu_fails_closed(self):
        raw=projection()+projection().splitlines()[0]+'\n'
        with self.assertRaises(ValueError):m.parse_projection(raw)
    def test_missing_container_fails_closed(self):
        raw=projection().replace('du|true|2|Error|110|','fake|true|2|Error|110|')
        with self.assertRaises(ValueError):m.parse_projection(raw)
    def test_wrong_node_fails_closed(self):
        with self.assertRaises(ValueError):m.parse_projection(projection().replace('precision-3680','hp',1))
    def test_oversized_projection_blocked(self):
        with self.assertRaises(ValueError):m.parse_projection('x'*70000)
    def test_missing_termination_fields_blocked(self):
        raw=projection().replace('cu|true|2|Error|110|2026-12-03T07:55:04Z','cu|true|2|Error||')
        with self.assertRaises(ValueError):m.parse_projection(raw)
    def test_boot_time(self):
        with mock.patch.object(m.time,'time',return_value=1796289999):
            bt=m.boot_time_from_proc('cpu 123 456\nbtime 1796284467\n')
        self.assertEqual(bt.isoformat(),'2026-12-03T07:54:27+00:00')
    def test_boot_time_ambiguous(self):
        with self.assertRaises(ValueError):m.boot_time_from_proc('btime 123\nbtime 123')
    def test_live_reject_wrong_context_before_reads(self):
        with mock.patch.object(m.os,'geteuid',return_value=1000),mock.patch.object(m,'_run',return_value='wrong') as run:
            with self.assertRaises(RuntimeError):m.live_snapshot()
            self.assertEqual(run.call_count,1)
    def test_live_snapshot_readonly_commands(self):
        values=['kubernetes-admin@kubernetes\n',projection()]
        with mock.patch.object(m.os,'geteuid',return_value=1000), mock.patch.object(m,'_run',side_effect=values) as run, mock.patch.object(m.Path,'read_text',return_value='btime 1796284467\n'), mock.patch.object(m.time,'time',return_value=1796289999):
            snap=m.live_snapshot()
        self.assertEqual(len(run.call_args_list),2)
        self.assertEqual(run.call_args_list[0].args[0],['kubectl','config','current-context'])
        self.assertEqual(run.call_args_list[1].args[0][:5],['kubectl','get','pods','-n',m.NAMESPACE])
        self.assertEqual(m.assess(snap)['incident_classification'],'MULTI_COMPONENT_POST_BOOT_TERMINATION_CLUSTER')
    def test_live_refuses_root(self):
        with mock.patch.object(m.os,'geteuid',return_value=0):
            with self.assertRaises(RuntimeError):m.live_snapshot()
    def test_snapshot_analysis_cli_no_mutation(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'snapshot.json';path.write_text(json.dumps(actual()))
            with mock.patch('sys.stdout',new_callable=io.StringIO) as stdout:
                rc=m.main(['--analyze-snapshot',str(path)])
            self.assertEqual(rc,0)
            self.assertEqual(json.loads(stdout.getvalue())['live_mutations'],0)
    def test_no_shell_invocation(self):
        p=subprocess.CompletedProcess(['kubectl'],0,b'ok\n',b'')
        with mock.patch.object(m.subprocess,'run',return_value=p) as run:
            m._run(['kubectl','config','current-context'])
            self.assertFalse(run.call_args.kwargs.get('shell',False))
            self.assertEqual(run.call_args.kwargs['stdin'],subprocess.DEVNULL)

if __name__=='__main__':unittest.main()
