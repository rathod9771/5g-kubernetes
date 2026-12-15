"""SYNTHETIC topology/state transitions; authentic projections remain labelled historical."""
import copy,json,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
from assurance.protocol_topology import resolve,correlate,profile
from assurance.model import digest
from assurance.store import Store
from assurance.engine import Engine
from assurance.catalog import load_catalog

class GenericProtocolTopology(unittest.TestCase):
 def setUp(self):
  self.now=2000000000.;self.t={'cluster_uid':'cluster','namespace_uid':'ns-uid','namespace':'n','observed_at':self.now,'provenance':'LIVE','complete':True,'pods':[],'services':[],'slices':[]}
  for i,name in enumerate(('cu','macro','small','amf'),1):
   self.t['pods'].append({'name':name,'uid':name,'namespace':'n','owner_uid':name+'-rs','pod_ip':'192.0.2.'+str(i),'host_network':False,'ready':True,'selector_labels_complete':True,'labels':{'app':name},'containers':[{'name':'app','container_id':name+'-cid','image_id':name+'-image','ports':[{'name':'control','protocol':'SCTP','port':38412 if name=='amf' else 38472}]}]})
  self.t['services']=[{'name':n,'uid':n+'-svc','namespace':'n','cluster_ips':['198.51.100.'+str(i)],'selector':{'app':n},'ports':[{'name':'control','protocol':'SCTP','port':38412 if n=='amf' else 38472,'target_port':'control'}]} for i,n in enumerate(('macro','small','amf'),1)]
  for s in self.t['services']:
   p=next(p for p in self.t['pods'] if p['name']==s['name'])
   self.t['slices'].append({'uid':s['name']+'-slice','namespace':'n','service_name':s['name'],'owner_service_uid':s['uid'],'ports':[{'name':'control','protocol':'SCTP','port':38412 if s['name']=='amf' else 38472}],'endpoints':[{'addresses':[p['pod_ip']],'conditions':{'ready':True,'serving':True,'terminating':False},'target_ref':{'kind':'Pod','namespace':'n','name':p['name'],'uid':p['uid']}}]})
  self.pins={k:self.t[k] for k in ('cluster_uid','namespace_uid','namespace')};self.pins['pods']={p['uid']:copy.deepcopy(p) for p in self.t['pods']};self.pins['services']={s['name']:s['uid'] for s in self.t['services']}
  self.edges=[{'id':'f1_'+n,'protocol':'F1','local_role':'cu','peer_role':n,'configured':True,'required':True} for n in ('macro','small')]+[{'id':'ngap','protocol':'NGAP','local_role':'cu','peer_role':'amf','configured':True,'required':True}]
  self.pins['sources']={}
  for edge in self.edges:
   for observer,peer in [('cu',edge['peer_role']),(edge['peer_role'],'cu')]:
    for kind in ('CURRENT_PROTOCOL_STATE','TRANSPORT_STATE','SETUP_EVENT'):
     sid=edge['id']+'/'+observer+'/'+kind
     self.pins['sources'][sid]={'review_id':'SYNTHETIC_REVIEW','observer_uid':observer,'peer_uid':peer,'container_name':'app','protocol':edge['protocol'],'kind':kind,'interface_id':edge['id'],'peer_identity_supported':True,'coverage_supported':True}
  self.deployment=profile({p['name']:p['uid'] for p in self.t['pods']},self.edges)
  self.endpoints={e['id']:{'address':self.t['services'][i]['cluster_ips'][0],'port':38412 if i==2 else 38472} for i,e in enumerate(self.edges)}
 def resolve(self,index=0):
  s=self.t['services'][index];return resolve(self.t,self.pins,s['cluster_ips'][0],s['ports'][0]['port'],now=self.now)
 def samples(self,state='UP',kind='CURRENT_PROTOCOL_STATE',edge=None):
  out=[]
  for e in self.edges if edge is None else [next(e for e in self.edges if e['id']==edge)]:
   for local,peer in [('cu',e['peer_role']),(e['peer_role'],'cu')]:
    p=self.pins['pods'][local];c=p['containers'][0]
    out.append({'interface_id':e['id'],'protocol':e['protocol'],'observer_uid':local,'peer_uid':peer,'peer_identity_verified':True,'topology_digest':digest(self.t),'provenance':'LIVE','observed_at':self.now,'container_name':c['name'],'container_id':c['container_id'],'image_id':c['image_id'],'semantic_review_id':'SYNTHETIC_REVIEW','source_id':e['id']+'/'+local+'/'+kind,'coverage_complete':True,'kind':kind,'state':state})
  return out
 def run_corr(self,rows):return correlate(self.t,self.pins,self.deployment,self.endpoints,rows,now=self.now)
 def test_direct_pod_ip(self):self.assertEqual(resolve(self.t,self.pins,'192.0.2.2',38472,now=self.now)['candidates'],['macro'])
 def test_service_vip_named_target(self):self.assertEqual(self.resolve()['status'],'RESOLVED');self.assertEqual(self.resolve()['health'],'UNKNOWN')
 def test_service_numeric_target(self):self.t['services'][0]['ports'][0]['target_port']=38472;self.assertEqual(self.resolve()['status'],'RESOLVED')
 def test_multiple_backends_across_slices_remain_ambiguous(self):
  other=copy.deepcopy(self.t['pods'][1]);other.update(uid='other',name='other',owner_uid='other-rs',pod_ip='192.0.2.20');self.t['pods'].append(other);self.pins['pods']['other']=copy.deepcopy(other)
  sl=copy.deepcopy(self.t['slices'][0]);sl['uid']='other-slice';sl['endpoints'][0].update(addresses=['192.0.2.20'],target_ref={'kind':'Pod','namespace':'n','name':'other','uid':'other'});self.t['slices'].append(sl)
  self.assertEqual(self.resolve()['status'],'AMBIGUOUS');self.assertEqual(self.run_corr(self.samples())[0]['f1_macro']['status'],'UNKNOWN')
 def test_missing_target_reference(self):self.t['slices'][0]['endpoints'][0]['target_ref']={};self.assertEqual(self.resolve()['status'],'UNKNOWN')
 def test_wrong_selector_or_incomplete_label_projection(self):
  self.t['services'][0]['selector']={'app':'cu'};self.assertEqual(self.resolve()['status'],'UNKNOWN')
  self.setUp();self.t['pods'][0]['selector_labels_complete']=False;self.assertEqual(self.resolve()['status'],'UNKNOWN')
 def test_changed_pod_container_service_and_owner(self):
  for change in ('uid','container','service','owner','namespace'):
   self.setUp()
   if change=='uid':self.t['pods'][1]['uid']='new'
   if change=='container':self.t['pods'][1]['containers'][0]['container_id']='new'
   if change=='service':self.t['services'][0]['uid']='new'
   if change=='owner':self.t['slices'][0]['owner_service_uid']='new'
   if change=='namespace':self.t['namespace_uid']='new'
   self.assertEqual(self.resolve()['status'],'UNKNOWN')
 def test_unready_published_endpoint_not_health(self):self.t['pods'][1]['ready']=False;self.assertEqual(self.resolve()['status'],'UNKNOWN')
 def test_wrong_endpoint_address_port_or_protocol(self):
  for change in ('address','port','protocol'):
   self.setUp()
   if change=='address':self.t['slices'][0]['endpoints'][0]['addresses']=['203.0.113.99']
   if change=='port':self.t['slices'][0]['ports'][0]['port']=9999
   if change=='protocol':self.t['slices'][0]['ports'][0]['protocol']='UDP'
   self.assertEqual(self.resolve()['status'],'UNKNOWN')
 def test_stale_future_or_incomplete_topology(self):
  for at in (self.now-121,self.now+1):self.t['observed_at']=at;self.assertEqual(self.resolve()['status'],'UNKNOWN')
  self.setUp();self.t['complete']=False;self.assertEqual(self.resolve()['status'],'UNKNOWN')
 def test_historical_setup_and_transport_never_current_health(self):
  for kind in ('SETUP_EVENT','TRANSPORT_STATE'):
   out,events=self.run_corr(self.samples(kind=kind));self.assertEqual(out['f1_macro']['status'],'UNKNOWN');self.assertEqual(events,[])
 def test_current_application_states_require_both_peers(self):
  rows=self.samples();out,_=self.run_corr(rows);self.assertEqual(out['f1_macro']['status'],'HEALTHY')
  rows=[r for r in rows if r['observer_uid']!='macro'];out,_=self.run_corr(rows);self.assertEqual(out['f1_macro']['status'],'UNKNOWN');self.assertEqual(out['f1_small']['status'],'HEALTHY')
 def test_independent_macro_small_and_ngap(self):
  rows=self.samples(edge='f1_small')+self.samples('DOWN',edge='f1_macro')+self.samples(edge='ngap');out,_=self.run_corr(rows)
  self.assertEqual([out[k]['status'] for k in ('f1_macro','f1_small','ngap')],['FAILED','HEALTHY','HEALTHY'])
 def test_contradiction_missing_markers_and_stale_states(self):
  rows=self.samples();rows[0]['state']='DOWN';self.assertEqual(self.run_corr(rows)[0]['f1_macro']['status'],'UNKNOWN')
  self.assertTrue(all(v['status']=='UNKNOWN' for v in self.run_corr([])[0].values()))
  for r in rows:r['observed_at']=self.now-121
  self.assertTrue(all(v['status']=='UNKNOWN' for v in self.run_corr(rows)[0].values()))
 def test_unreviewed_or_wrong_container_peer_or_topology(self):
  for key,value in [('semantic_review_id',''),('container_id','new'),('peer_uid','unrelated'),('topology_digest','old'),('peer_identity_verified',False)]:
   rows=self.samples()
   for row in rows:row[key]=value
   self.assertTrue(all(v['status']=='UNKNOWN' for v in self.run_corr(rows)[0].values()))
 def test_monolithic_gnb_without_f1(self):
  d=profile({'gnb':'cu','amf':'amf'},[{'id':'ngap','protocol':'NGAP','local_role':'gnb','peer_role':'amf','configured':True,'required':True}]);self.assertEqual(len(d['interfaces']),1)
 def test_oran_e2_unconfigured_not_failed(self):
  d=profile({'cu':'cu','du':'macro'},[{'id':'e2','protocol':'E2','configured':False,'required':False}]);out,_=correlate(self.t,self.pins,d,{},[],now=self.now);self.assertEqual(out['e2']['status'],'NOT_CONFIGURED')
 def test_application_transport_contradiction_not_healthy(self):
  out,events=self.run_corr(self.samples()+self.samples('DOWN','TRANSPORT_STATE'));self.assertTrue(all(v['status']=='UNKNOWN' for v in out.values()));self.assertEqual(events,[])
 def test_persistent_incident_reopen_dedup_closure_audit_zero_execution(self):
  with tempfile.TemporaryDirectory() as tmp,patch('assurance.policy.ProductionExecutor.execute',side_effect=AssertionError('NO_EXECUTION')):
   path=Path(tmp)/'SYNTHETIC.sqlite';store=Store(path)
   def emit(state):
    e=Engine(store,load_catalog(),lambda:self.now)
    for event in self.run_corr(self.samples(state)+self.samples(state,'TRANSPORT_STATE'))[1]:e.ingest(event)
    e.refresh()
   emit('DOWN');self.now+=60;self.t['observed_at']=self.now;emit('DOWN');self.assertEqual(len(store.snapshot()['incident']),3)
   emit('DOWN');self.assertEqual(len(store.snapshot()['incident']),3);store=Store(path)
   self.now+=1;self.t['observed_at']=self.now;emit('UP');self.now+=60;self.t['observed_at']=self.now;emit('UP')
   self.assertTrue(all(i['state']=='RESOLVED' for i in store.snapshot()['incident']));self.assertTrue(store.verify_audit());self.assertTrue(all(a.get('attempts',0)==0 for a in store.snapshot()['action']))
 def test_authentic_production_logs_missing_markers_remain_unknown(self):
  history=json.loads((Path(__file__).parent/'fixtures/protocol-mapping-production-summary.json').read_text())
  self.assertEqual(history['log_counts'],[0,90,90,0]);self.assertEqual(history['protocol_marker_counts'],[0,0,0,0]);self.assertEqual(history['selector_label_coverage'],'NOT_RETAINED_IN_MAPPING_PROJECTION')
  self.t['complete']=False;out,events=self.run_corr([]);self.assertTrue(all(v['status']=='UNKNOWN' for v in out.values()));self.assertEqual(events,[])

 def test_source_cannot_self_approve_its_semantics(self):
  self.pins['sources']={};out,events=self.run_corr(self.samples());self.assertTrue(all(v['status']=='UNKNOWN' for v in out.values()));self.assertEqual(events,[])
 def test_source_contract_peer_or_container_drift_rejected(self):
  for source in self.pins['sources'].values():source['container_name']='sidecar'
  self.assertTrue(all(v['status']=='UNKNOWN' for v in self.run_corr(self.samples())[0].values()))

 def test_transport_peer_disagreement_blocks_application_health(self):
  rows=self.samples()+self.samples(kind='TRANSPORT_STATE');rows[-1]['state']='DOWN'
  out,events=self.run_corr(rows);self.assertEqual(out['ngap']['status'],'UNKNOWN');self.assertFalse(any(e['alarm_type']=='NGAPAssociationLost' for e in events))
