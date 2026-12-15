"""SYNTHETIC raw Kubernetes responses; no API requests or real journal writes."""
import copy,json,sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import test_assurance_protocol_topology as existing
from assurance.topology_projection import prepare
from assurance.protocol_topology import resolve

class TopologyProjection(unittest.TestCase):
 def setUp(self):
  self.old=existing.GenericProtocolTopology();self.old.setUp();self.now=self.old.now
  t=self.old.t;self.scope={k:t[k] for k in ('cluster_uid','namespace_uid','namespace')}
  self.pods=[]
  for p in t['pods']:
   self.pods.append({'metadata':{'name':p['name'],'uid':p['uid'],'namespace':p['namespace'],'labels':{**p['labels'],'private-unneeded':'DO_NOT_KEEP'},'annotations':{'token':'DO_NOT_KEEP'},'ownerReferences':[{'kind':'ReplicaSet','controller':True,'uid':p['owner_uid']}]},'spec':{'hostNetwork':False,'containers':[{'name':c['name'],'env':[{'name':'PRIVATE','value':'DO_NOT_KEEP'}],'ports':[{'name':v['name'],'protocol':v['protocol'],'containerPort':v['port']} for v in c['ports']]} for c in p['containers']]},'status':{'podIP':p['pod_ip'],'conditions':[{'type':'Ready','status':'True'}],'containerStatuses':[{'name':c['name'],'containerID':c['container_id'],'imageID':c['image_id'],'ready':True,'restartCount':6} for c in p['containers']]}})
  def env(value):return {'provenance':'LIVE','observed_at':self.now,'complete':True,'value':value}
  self.before={**env({'kind':'PodList','metadata':{},'items':self.pods}),'unfiltered_namespace_list':True};self.after=copy.deepcopy(self.before)
  self.services=[env({'kind':'Service','metadata':{'name':s['name'],'uid':s['uid'],'namespace':'n'},'spec':{'clusterIPs':s['cluster_ips'],'selector':s['selector'],'ports':[{'name':p['name'],'protocol':p['protocol'],'port':p['port'],'targetPort':p['target_port']} for p in s['ports']]}}) for s in t['services']]
  rows=[]
  for sl in t['slices']:
   rows.append({'metadata':{'uid':sl['uid'],'namespace':'n','labels':{'kubernetes.io/service-name':sl['service_name']},'ownerReferences':[{'kind':'Service','controller':True,'uid':sl['owner_service_uid']}]},'ports':sl['ports'],'endpoints':[{'addresses':e['addresses'],'conditions':e['conditions'],'targetRef':e['target_ref']} for e in sl['endpoints']]})
  self.slices=[env({'kind':'EndpointSliceList','metadata':{},'items':rows})]
 def run_projection(self):return prepare(self.before,self.after,self.services,self.slices,self.scope,now=self.now)
 def test_complete_projection_resolves_vip_and_direct_peer(self):
  r=self.run_projection();self.assertEqual(r['status'],'PREPARED');self.assertEqual(r['protocol_health'],'UNKNOWN')
  for ip in ('198.51.100.1','192.0.2.2'):self.assertEqual(resolve(r['topology'],self.old.pins,ip,38472,now=self.now)['candidates'],['macro'])
 def test_only_needed_selector_labels_and_no_secret_or_raw_specs(self):
  r=self.run_projection();self.assertNotIn('DO_NOT_KEEP',json.dumps(r));self.assertEqual(r['topology']['pods'][0]['labels'],{'app':'amf'})
  self.assertFalse(r['topology']['pods'][0]['host_network'])
 def test_oldest_timestamp_and_digest(self):
  self.before['observed_at']-=5;r=self.run_projection();self.assertEqual(r['topology']['observed_at'],self.now-5);self.assertEqual(len(r['topology_digest']),64)
 def test_stale_future_or_skew_is_unknown(self):
  for age in (121,-1,11):
   self.setUp();self.before['observed_at']=self.now-age;self.assertEqual(self.run_projection()['status'],'UNKNOWN')
 def test_missing_coverage_or_paginated_list_is_unknown(self):
  for kind in ('coverage','continue','remaining','complete'):
   self.setUp()
   if kind=='coverage':self.before['unfiltered_namespace_list']=False
   if kind=='continue':self.before['value']['metadata']['continue']='next'
   if kind=='remaining':self.before['value']['metadata']['remainingItemCount']=1
   if kind=='complete':self.before['complete']=False
   self.assertEqual(self.run_projection()['status'],'UNKNOWN')
 def test_changed_identity_restarts_ports_and_readiness_fail_continuity(self):
  for kind in ('pod','owner','container','restart','ready','port'):
   self.setUp();p=self.after['value']['items'][1]
   if kind=='pod':p['metadata']['uid']='new'
   if kind=='owner':p['metadata']['ownerReferences'][0]['uid']='new'
   if kind=='container':p['status']['containerStatuses'][0]['containerID']='new'
   if kind=='restart':p['status']['containerStatuses'][0]['restartCount']+=1
   if kind=='ready':p['status']['conditions'][0]['status']='False'
   if kind=='port':p['spec']['containers'][0]['ports'][0]['containerPort']=1
   self.assertEqual(self.run_projection()['status'],'UNKNOWN')
 def test_host_network_preserved_not_assumed_safe(self):
  for e in (self.before,self.after):e['value']['items'][1]['spec']['hostNetwork']=True
  r=self.run_projection();self.assertEqual(r['status'],'PREPARED');self.assertEqual(resolve(r['topology'],self.old.pins,'198.51.100.1',38472,now=self.now)['status'],'UNKNOWN')
 def test_missing_raw_spec_cannot_reconstruct_host_network(self):
  del self.before['value']['items'][0]['spec'];self.assertEqual(self.run_projection()['status'],'UNKNOWN')
 def test_owner_and_target_reference_semantics(self):
  sl=self.slices[0]['value']['items'][0];sl['metadata']['ownerReferences'][0]['kind']='ReplicaSet';self.assertEqual(self.run_projection()['status'],'UNKNOWN')
  self.setUp();del self.slices[0]['value']['items'][0]['endpoints'][0]['targetRef'];r=self.run_projection();self.assertEqual(resolve(r['topology'],self.old.pins,'198.51.100.1',38472,now=self.now)['status'],'UNKNOWN')
 def test_duplicates_or_cross_namespace_fail_closed(self):
  self.before['value']['items'].append(copy.deepcopy(self.pods[0]));self.assertEqual(self.run_projection()['status'],'UNKNOWN')
  self.setUp();self.pods[0]['metadata']['namespace']='other';self.assertEqual(self.run_projection()['status'],'UNKNOWN')
 def test_selector_mismatch_does_not_make_connection_failed(self):
  self.services[0]['value']['spec']['selector']={'app':'not-present'};r=self.run_projection();out=resolve(r['topology'],self.old.pins,'198.51.100.1',38472,now=self.now);self.assertEqual(out['status'],'UNKNOWN');self.assertEqual(out['health'],'UNKNOWN')

 def test_direct_ip_profile_does_not_require_services(self):
  self.services=[];self.slices=[];r=self.run_projection();self.assertEqual(r['status'],'PREPARED')
  self.assertEqual(resolve(r['topology'],self.old.pins,'192.0.2.2',38472,now=self.now)['candidates'],['macro'])
