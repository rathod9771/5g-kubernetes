"""Synthetic timestamp/ledger tests, not fault-performance ground truth."""
import copy,json,math,pathlib,sys,tempfile,unittest
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'scripts'))
from layer3.protocol_kpi import *
from assurance.store import Store

class KPITests(unittest.TestCase):
 def events(self):
  return [{'procedure':'ngap_setup','workload':'opaque-cu','incarnation':'boot1','peer':'opaque-amf','operation':'request1','clock_domain':'capture1','stage':s,'outcome':o,'at_ns':n} for s,o,n in [('start','request',1000000000),('end','success',1000000001)]]
 def test_nanosecond_normalization(self):self.assertEqual(timestamp_ns('1795605269.279843604'),1795605269279843604)
 def test_invalid_epoch(self):
  for x in ('nan','-1','1.1234567890','1e9',1.0,True):
   with self.subTest(x=x),self.assertRaises(ValueError):timestamp_ns(x)
 def test_one_ns(self):self.assertEqual(latency(self.events(),'ngap_setup')['seconds'],1e-9)
 def test_zero_latency_is_valid(self):
  e=self.events();e[1]['at_ns']=e[0]['at_ns'];self.assertEqual(latency(e,'ngap_setup')['seconds'],0)
 def test_input_order_not_capture_order(self):self.assertEqual(latency(self.events()[::-1],'ngap_setup')['status'],'MEASURED')
 def test_duplicate_delivery(self):self.assertEqual(latency(self.events()*2,'ngap_setup')['status'],'MEASURED')
 def test_missing_incomplete_failed_and_reversed(self):
  for e,complete in [(self.events()[:1],True),(self.events(),False),([],True)]:self.assertEqual(latency(e,'ngap_setup',complete=complete)['status'],'UNKNOWN')
  for key,val in [('at_ns',0),('outcome','failure'),('operation','other'),('incarnation','boot2'),('peer','other'),('clock_domain','other')]:
   e=self.events();e[1][key]=val;self.assertEqual(latency(e,'ngap_setup')['status'],'UNKNOWN')
 def test_timing_limit(self):
  e=self.events();e[1]['at_ns']=e[0]['at_ns']+60000000001;self.assertEqual(latency(e,'ngap_setup')['status'],'UNKNOWN')
 def test_independent_peer_not_merged(self):
  e=self.events();f=copy.deepcopy(e)
  for x in f:x['peer']='small-du'
  self.assertEqual(latency(e+f,'ngap_setup')['status'],'UNKNOWN')
 def packets(self):
  return [{'frame.time_epoch':t,'ip.src':s,'ip.dst':d,'ngap.procedureCode':'21',k:'1'} for t,s,d,k in [('1.000000000','127.0.0.1','127.0.0.2','ngap.initiatingMessage_element'),('1.100000000','127.0.0.2','127.0.0.1','ngap.successfulOutcome_element')]]
 def test_packet_pair_and_no_fabricated_registration(self):
  r=packet_measurements(self.packets(),complete=True,binding='a'*64);self.assertEqual(r['ngap_setup']['seconds'],.1);self.assertIsNone(r['registration']['seconds'])
 def test_packet_missing_peer_wrong_peer_retransmission(self):
  for mode in ('missing','mismatch','retransmit'):
   r=self.packets()
   if mode=='missing':del r[0]['ip.src']
   if mode=='mismatch':r[1]['ip.dst']='127.0.0.3'
   if mode=='retransmit':r.append(dict(r[0]))
   self.assertEqual(packet_measurements(r,complete=True,binding='a'*64)['ngap_setup']['status'],'UNKNOWN')
 def test_bound_and_identity(self):
  with self.assertRaises(ValueError):packet_measurements([],complete=True,binding='unverified')
  with self.assertRaises(ValueError):packet_measurements([{}]*20001,complete=True,binding='a'*64)
 def test_durable_dedup_histogram_and_freshness(self):
  with tempfile.TemporaryDirectory() as d:
   store=Store(pathlib.Path(d)/'new.sqlite');l=Ledger(store);m=packet_measurements(self.packets(),complete=True,binding='a'*64)
   self.assertTrue(l.ingest('cran-srsran','initial','a'*64,m));self.assertFalse(Ledger(Store(store.path)).ingest('cran-srsran','initial','a'*64,m))
   text=l.exposition(1.1);self.assertIn('histogram',text);self.assertIn('provenance="retained_native"',text);self.assertNotIn('opaque',text);self.assertNotIn('127.0.0',text);self.assertTrue(store.verify_audit())
   line=next(s for s in l.exposition(200).splitlines() if s.startswith('l3_protocol_evidence_fresh{architecture="cran-srsran",phase="initial",procedure="ngap_setup"'));self.assertTrue(line.endswith(' 0'))
   m['ngap_setup']['seconds']=.2
   with self.assertRaises(ValueError):l.ingest('cran-srsran','initial','a'*64,m)
 def test_unsafe_labels_and_values(self):
  with tempfile.TemporaryDirectory() as d:
   l=Ledger(Store(pathlib.Path(d)/'new.sqlite'));m=packet_measurements([],complete=False,binding='a'*64)
   for arch,phase in [('subscriber','initial'),('cran-srsran','unbounded')]:
    with self.assertRaises(ValueError):l.ingest(arch,phase,'a'*64,m)
   m['ngap_setup']={'status':'MEASURED','seconds':float('nan'),'observed_at_ns':1}
   with self.assertRaises(ValueError):l.ingest('cran-srsran','initial','a'*64,m)
 def test_missing_series_not_zero_duration(self):
  with tempfile.TemporaryDirectory() as d:
   t=Ledger(Store(pathlib.Path(d)/'new.sqlite')).exposition(1);self.assertNotIn('_bucket{',t);self.assertLess(len(t.splitlines()),500)
 def test_counter_monotonicity_freshness_boundaries_and_redaction(self):
  with tempfile.TemporaryDirectory() as d:
   l=Ledger(Store(pathlib.Path(d)/'new.sqlite'));m=packet_measurements(self.packets(),complete=True,binding='a'*64)
   m['ngap_setup']['reason']='SUPI=PRIVATE_NOT_TO_RETAIN'
   l.ingest('cran-srsran','initial','a'*64,m);l.ingest('cran-srsran','initial','b'*64,m)
   prefix='{architecture="cran-srsran",phase="initial",procedure="ngap_setup",provenance="retained_native"}'
   self.assertIn('l3_protocol_native_duration_seconds_count'+prefix+' 2',l.exposition(1.1))
   for now,expected in [(1.1,1),(121.1,1),(121.100000001,0),(1,0)]:
    self.assertIn('l3_protocol_evidence_fresh'+prefix+' '+str(expected),l.exposition(now))
   with l.store.read() as db:self.assertNotIn('PRIVATE_NOT_TO_RETAIN',json.dumps(l.store.all(db,'protocol_kpi')))
 def test_ledger_bound_and_journal_continuity(self):
  with tempfile.TemporaryDirectory() as d:
   l=Ledger(Store(pathlib.Path(d)/'new.sqlite'));m=packet_measurements([],complete=False,binding='a'*64)
   for i in range(256):l.ingest('cran-srsran','initial',format(i,'064x'),m)
   with self.assertRaises(ValueError):l.ingest('cran-srsran','initial','f'*64,m)
   self.assertTrue(l.store.verify_audit())
if __name__=='__main__':unittest.main()
