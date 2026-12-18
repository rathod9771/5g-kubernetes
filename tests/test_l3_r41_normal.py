"""Normal mode admission and source collision safety tests, offline."""
import unittest, tempfile
from pathlib import Path
from scripts.assurance.cli import persist_collection
from scripts.assurance.engine import Engine
from scripts.assurance.store import Store
from scripts.assurance.catalog import load_catalog
from scripts.assurance.l3_r41_persistence import SOURCE, SHADOW, NS, validate_normal_path

class NormalTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory(); self.addCleanup(temp.cleanup)
        self.root=Path(temp.name); self.runtime=self.root/'.runtime';self.runtime.mkdir(mode=0o700)
        self.store=Store(self.runtime/'assurance.sqlite');self.t=1700000000.
        self.engine=Engine(self.store,load_catalog(),lambda:self.t)
        self.engine.control('OBSERVE_ONLY',emergency_stop=False)
    def event(self,policy='F1AssociationLost',status='firing'):
        resolved=status=='resolved'
        return {'alarm_type':policy,'resource':'du/f1c/cu' if policy=='F1AssociationLost' else 'cu/n2/amf',
          'service':'ran','node':'node','cluster':'cluster','namespace':NS,'status':status,
          'timestamp':self.t,'source':SHADOW,'observations':{'resource_uid':'du' if policy=='F1AssociationLost' else 'cu',
          'f1_association' if policy=='F1AssociationLost' else 'ngap_association':resolved,'pod_ready':True}}
    def cycle(self,events=(),legacy=(),advance=0,enabled=True):
        self.t+=advance
        telemetry={'cluster':'cluster','r41_collector_shadow':{'schema':'r41-normal-collector-shadow-v1',
           'mode':'SHADOW','status':'SAMPLED','execution_allowed':False,
           'roles':{'amf':{'status':'BOUND','pod_ready':True,'app_ready':True,'node_ready':True}},
           'candidate_events':[{**e,'timestamp':self.t} for e in events]}}
        persist_collection(self.store,telemetry,[{**e,'timestamp':self.t} for e in legacy],
           clock=lambda:self.t,r41_normal=enabled)
        return telemetry
    def records(self,kind):
        with self.store.read() as db:return self.store.all(db,kind)
    def test_normal_mode(self):
        e=self.event();self.cycle([e]);t=self.cycle([e],advance=60)
        self.assertEqual(t['r41_persistence']['mode'],'NORMAL')
        self.assertEqual(len(self.records('incident')),1)
        self.assertEqual(self.records('action')[0]['execution_status'],'DISABLED')
        self.assertFalse(self.records('execution'));self.assertTrue(self.store.verify_audit())
    def test_normal_missing_governance(self):
        fresh=Store(self.runtime/'other.sqlite')
        with self.assertRaises(PermissionError):persist_collection(fresh,{},[],clock=lambda:self.t,r41_normal=True)
        self.assertFalse(fresh.snapshot()['telemetry'])
    def test_mutually_exclusive(self):
        with self.assertRaises(ValueError):persist_collection(self.store,{},[],r41_normal=True,r41_trial=True)
    def test_normal_path(self):
        self.assertEqual(validate_normal_path(None,self.runtime,self.root),self.runtime/'assurance.sqlite')
        with self.assertRaises(ValueError):validate_normal_path(self.store.path,self.runtime,self.root)
        self.engine.control('OBSERVE_ONLY',emergency_stop=True)
        with self.assertRaises(PermissionError):validate_normal_path(None,self.runtime,self.root)
    def test_missing_normal_journal(self):
        self.runtime.joinpath('assurance.sqlite').unlink()
        with self.assertRaises(ValueError):validate_normal_path(None,self.runtime,self.root)
        self.assertFalse(self.runtime.joinpath('assurance.sqlite').exists())
    def test_normal_bad_permissions(self):
        self.runtime.chmod(0o777)
        with self.assertRaises(ValueError):validate_normal_path(None,self.runtime,self.root)
    def test_legacy_collision(self):
        e=self.event();self.cycle([e]);t=self.cycle([e],legacy=[{**e,'source':'legacy'}],advance=60)
        a=self.records('alarm')[0];self.assertEqual(a['source'],SOURCE);self.assertTrue(a['stale'])
        self.assertEqual(t['r41_persistence']['accepted'],0);self.assertFalse(self.records('incident'))
    def test_external_collision(self):
        e=self.event();self.cycle([e]);self.t+=60
        a=self.engine.ingest({**e,'source':'legacy','timestamp':self.t})
        self.assertEqual(a['source'],SOURCE);self.assertTrue(a['stale']);self.assertFalse(self.records('incident'))
    def test_direct_r41_not_admitted(self):
        with self.assertRaises(PermissionError):self.engine.ingest({**self.event(),'source':SOURCE})
        self.assertFalse(self.records('alarm'))
    def test_off_invalidates(self):
        self.cycle([self.event()]);self.cycle(advance=60,enabled=False)
        self.assertTrue(self.records('alarm')[0]['stale']);self.assertFalse(self.records('incident'))
    def test_stale_cleared_member_cannot_resolve(self):
        a=self.event();b=self.event('NGAPAssociationLost')
        self.cycle([a,b]);self.cycle([a,b],advance=60)
        ar=self.event(status='resolved');br=self.event('NGAPAssociationLost','resolved')
        self.cycle([ar,b],advance=10);self.cycle([ar,b],advance=60)
        self.assertEqual(self.records('incident')[0]['state'],'APPROVAL_PENDING')
        self.cycle([br],advance=10);self.cycle([br],advance=60)
        self.assertNotEqual(self.records('incident')[0]['state'],'RESOLVED')
        self.cycle([ar,br],advance=10)
        self.assertEqual(self.records('incident')[0]['state'],'RESOLVED')
    def test_changed_evidence_invalid_before_parent_analysis(self):
        parent={**self.event(),'alarm_type':'CUUnavailable','resource':'cu-pod','source':'legacy',
            'observations':{'resource_uid':'cu','pod_ready':False}}
        e=self.event();self.cycle([e],legacy=[parent])
        self.cycle([e],legacy=[parent],advance=60)
        self.assertTrue(self.records('incident'))
        # R41 child was inhibited, not linked. A current resolution must not
        # create an incident from the prior firing sample during parent ingestion.
        pr={**parent,'status':'resolved','observations':{'resource_uid':'cu','pod_ready':True}}
        self.cycle([e],legacy=[pr],advance=5)
        self.cycle([self.event(status='resolved')],legacy=[pr],advance=60)
        self.assertFalse(any(a.get('incident_id') for a in self.records('alarm') if a['alarm_type']=='F1AssociationLost'))
    def test_audit_retained(self):
        self.cycle([self.event(status='resolved')]);self.assertTrue(self.store.verify_audit())
        self.assertFalse(self.records('execution'))

if __name__=='__main__':unittest.main()
