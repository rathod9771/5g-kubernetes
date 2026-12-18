import tempfile, unittest, copy
from pathlib import Path
from scripts.assurance.cli import persist_collection
from scripts.assurance.store import Store
from scripts.assurance.engine import Engine
from scripts.assurance.catalog import load_catalog
from scripts.assurance.l3_r41_persistence import SOURCE, SHADOW, NS, validate_trial_path

class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.store=Store(Path(self.tmp.name)/'r41-trial.sqlite');self.t=1700000000.;self.engine=Engine(self.store,load_catalog(),lambda:self.t)
    def event(self,policy='F1AssociationLost',status='firing'):
        resolved=status=='resolved';resource='du/f1c/cu';service='ran';obs={'resource_uid':'du','f1_association':resolved,'pod_ready':True}
        if policy=='NGAPAssociationLost':resource='cu/n2/amf';obs={'resource_uid':'cu','ngap_association':resolved,'pod_ready':True}
        if policy=='AMFUnavailable':resource='amf-pod';service='core';obs={'resource_uid':'amf','pod_ready':resolved,'metric_present':True,'service_degraded':not resolved,'protected_state':True}
        return dict(alarm_type=policy,status=status,resource=resource,service=service,node='node',cluster='cluster',namespace=NS,timestamp=self.t,source=SHADOW,observations=obs)
    def cycle(self,events=(),*,enabled=True,amf=True,legacy=(),advance=0):
        self.t+=advance
        ev=[{**x,'timestamp':self.t} for x in events]
        tel={'cluster':'cluster','r41_collector_shadow':{'schema':'r41-normal-collector-shadow-v1','mode':'SHADOW','status':'SAMPLED','execution_allowed':False,'roles':{'amf':{'status':'BOUND','pod_ready':amf,'app_ready':amf,'node_ready':True}},'candidate_events':ev}}
        persist_collection(self.store,tel,list(legacy),clock=lambda:self.t,r41_trial=enabled);return tel
    def snap(self):return self.store.snapshot()
    def alarms(self):return {a['alarm_type']:a for a in self.snap()['alarm']}
    def test_off(self):
        self.cycle([self.event()],enabled=False);self.assertEqual(self.alarms(),{})
    def test_healthy(self):
        self.cycle([self.event(p,'resolved') for p in ('AMFUnavailable','F1AssociationLost','NGAPAssociationLost')]);self.assertEqual(len(self.alarms()),3);self.assertTrue(all(a['state']=='CLEARED' for a in self.alarms().values()));self.assertFalse(self.snap()['incident'])
    def test_sampled_persistence_clear(self):
        e=self.event();self.cycle([e]);self.cycle([e],advance=30);self.t+=30;self.engine.refresh();self.assertFalse(self.snap()['incident']);self.cycle([e]);self.assertEqual(len(self.snap()['incident']),1)
        r=self.event(status='resolved');self.cycle([r],advance=10);self.assertNotEqual(self.alarms()['F1AssociationLost']['state'],'CLEARED');self.cycle([r],advance=60);self.assertEqual(self.alarms()['F1AssociationLost']['state'],'CLEARED');self.assertEqual(self.snap()['incident'][0]['state'],'RESOLVED');self.assertTrue(self.store.verify_audit())
    def test_missing_resets(self):
        e=self.event();self.cycle([e]);self.cycle([e],advance=30);self.cycle([],advance=15);self.assertTrue(self.alarms()['F1AssociationLost']['stale']);self.cycle([e],advance=15);self.assertEqual(self.alarms()['F1AssociationLost']['samples'],1);self.assertFalse(self.snap()['incident']);self.cycle([e],advance=60);self.assertEqual(len(self.snap()['incident']),1)
    def test_missing_never_clears(self):
        e=self.event();self.cycle([e]);self.cycle([e],advance=60);r=self.event(status='resolved');self.cycle([r],advance=5);self.cycle([],advance=30);self.cycle([r],advance=30);self.assertNotEqual(self.alarms()['F1AssociationLost']['state'],'CLEARED');self.cycle([r],advance=60);self.assertEqual(self.alarms()['F1AssociationLost']['state'],'CLEARED')
    def test_gap(self):
        e=self.event();self.cycle([e]);self.cycle([e],advance=86);self.assertEqual(self.alarms()['F1AssociationLost']['samples'],1);self.assertFalse(self.snap()['incident'])
    def test_ngap_dependency(self):
        self.cycle([self.event('NGAPAssociationLost'),self.event('AMFUnavailable')],amf=False);self.assertEqual(set(self.alarms()),{'AMFUnavailable'});self.assertTrue(self.alarms()['AMFUnavailable']['observations']['protected_state'])
    def test_duplicate_batch(self):
        e=self.event();self.cycle([e,e]);self.assertFalse(self.alarms())
    def test_wrong_scope(self):
        e=self.event();e['namespace']='other';self.cycle([e]);self.assertFalse(self.alarms())
    def test_old_source_conflict(self):
        e=self.event();self.engine.ingest({**e,'source':'legacy'});self.cycle([e],advance=60);self.assertEqual(self.alarms()['F1AssociationLost']['source'],'legacy')
    def test_same_key_uid_conflict(self):
        e=self.event('AMFUnavailable');self.cycle([e]);e['observations']['resource_uid']='amf-other';self.cycle([e],advance=60);a=self.alarms()['AMFUnavailable'];self.assertEqual(a['observations']['resource_uid'],'amf');self.assertTrue(a['stale'])
    def test_governance(self):
        self.engine.control('OBSERVE_ONLY',emergency_stop=True)
        with self.assertRaises(PermissionError):self.cycle([self.event()])
        self.assertFalse(self.alarms())
    def test_correlation_resource_ids(self):
        a=self.event();b=self.event('NGAPAssociationLost');self.cycle([a,b]);self.cycle([a,b],advance=60);s=self.snap();self.assertEqual(len(s['incident']),1);self.assertEqual(set(s['incident'][0]['resource_ids']),{'cu','du'});self.assertEqual(s['action'][0]['execution_status'],'DISABLED')
    def test_trial_path(self):
        runtime=Path(self.tmp.name)/'runtime';runtime.mkdir();validate_trial_path(self.store.path,runtime)
        for bad in (None,runtime/'r41-trial.sqlite',Path(self.tmp.name)/'assurance.sqlite'):
            with self.assertRaises(ValueError):validate_trial_path(bad,runtime)
    def test_audit_no_execution(self):
        e=self.event('AMFUnavailable');self.cycle([e]);self.cycle([e],advance=60);s=self.snap();self.assertEqual(s['incident'][0]['state'],'ESCALATED');self.assertTrue(self.store.verify_audit());self.assertEqual(s['action'][0]['execution_status'],'DISABLED')
        with self.store.read() as db:self.assertEqual(self.store.all(db,'execution'),[])

if __name__=='__main__':unittest.main()
