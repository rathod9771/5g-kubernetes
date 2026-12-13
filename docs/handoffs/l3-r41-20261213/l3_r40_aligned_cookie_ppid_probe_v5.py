#!/usr/bin/env python3
"""L3-R40 v5: strict, offline-only handshake/COOKIE/PPID audit.

No PCAP writes, capture, network access, journal writes or production operations.
Never prints raw addresses, packet payloads, SCTP verification tags or identities.
All findings are historical candidates, NOT 3GPP procedure authentication.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import stat
import sys
import unittest

REPO = Path('/home/administrator/rajdeep/dell-fresh-installer')
V1 = Path('/home/administrator/Downloads/l3_r40_sctp_asymmetry_probe_v1.py')
V1_SHA256 = '8b2dde3a3a864c20328f00197e3c234ebed23464279118f1956baa8fecb7d93f'
PCAP = Path('/home/administrator/rajdeep/install-logs/protocol-captures/cran-srsran-setup-20261127T053117Z.pcap')
SPEC = (('NGAP', 117, 121, 21, 60, 'ngap.NGAP_PDU', 'ngap.procedureCode'),
        ('F1AP', 135, 140, 1, 62, 'f1ap.F1AP_PDU', 'f1ap.procedureCode'))


def val(row, key):
    raw = row.get(key)
    if not isinstance(raw, str) or not raw or ',' in raw:
        return None
    try:
        n = int(raw, 16 if raw.lower().startswith('0x') else 10)
    except ValueError:
        return None
    return n if n >= 0 else None


def stamp(row):
    from math import isfinite
    try:
        x = float(row['frame.time_relative'])
        return x if isfinite(x) and x >= 0 else None
    except (KeyError, ValueError, TypeError):
        return None


def addr(row):
    for v in ('ip', 'ipv6'):
        a, b = row.get(v+'.src'), row.get(v+'.dst')
        if isinstance(a, str) and isinstance(b, str) and a and b and ',' not in a and ',' not in b:
            return a, b
    return None


def port_pair(row):
    a, b = val(row, 'sctp.srcport'), val(row, 'sctp.dstport')
    return (a, b) if a is not None and b is not None else None


def has_chunk(row, value):
    raw = row.get('sctp.chunk_type', '')
    if not isinstance(raw, str):
        return False
    try:
        return value in [int(v.strip(),16 if v.strip().lower().startswith('0x') else 10)
                         for v in raw.split(',') if v.strip()]
    except ValueError:
        return False


def qualify(rows, proto, req_id, rsp_id, code, ppid, pdu_field, code_field):
    result = {
        'state': 'INCONCLUSIVE', 'protocol':proto,
        'procedure_code_consistent':False,
        'expected_sctp_ppid':ppid,
        'request_ppid_expected':False, 'response_ppid_expected':False,
        'request_response_ports_reversed':False,
        'request_response_ip_fully_reversed':False,
        'tag_consistent_candidates':0,
        'data_address_aligned_candidates':0,
        'data_aligned_candidates_with_ordered_cookie':0,
        'ordered_cookie_packet_pairs_for_aligned_candidates':0,
        'data_aligned_candidate_one_cookie_packet_pair':False,
        'transport_association_authenticated':False,
        'f1ap_ngap_procedure_authenticated':False,
        'current_workload_identity_bound':False,
    }
    req, rsp = rows.get(req_id), rows.get(rsp_id)
    if not isinstance(req,dict) or not isinstance(rsp,dict):
        result['state'] = 'SETUP_FRAME_MISSING'
        return result
    rq_t, rs_t = stamp(req), stamp(rsp)
    rq_ip, rs_ip = addr(req), addr(rsp)
    rq_ports, rs_ports = port_pair(req), port_pair(rsp)
    result['procedure_code_consistent'] = (
        val(req,pdu_field)==0 and val(rsp,pdu_field)==1 and
        val(req,code_field)==code and val(rsp,code_field)==code)
    result['request_ppid_expected'] = val(req,'sctp.data_payload_proto_id')==ppid
    result['response_ppid_expected'] = val(rsp,'sctp.data_payload_proto_id')==ppid
    result['request_response_ports_reversed'] = bool(rq_ports and rs_ports==rq_ports[::-1])
    result['request_response_ip_fully_reversed'] = bool(rq_ip and rs_ip and rq_ip==rs_ip[::-1])
    if not (rq_t is not None and rs_t is not None and rq_t<rs_t and
            result['procedure_code_consistent'] and result['request_ppid_expected'] and
            result['response_ppid_expected'] and result['request_response_ports_reversed']):
        result['state'] = 'SETUP_FIELDS_OR_PPID_INCONSISTENT'
        return result
    prior = [x for x in rows.values() if isinstance(x,dict) and
             stamp(x) is not None and stamp(x)<rq_t]
    if len(prior)>4096:
        result['state']='EXTRACTION_BUDGET_EXCEEDED'
        return result
    initiations=[x for x in prior if has_chunk(x,1) and port_pair(x)==rq_ports]
    acknowledgements=[x for x in prior if has_chunk(x,2) and port_pair(x)==rs_ports]
    echoes=[x for x in prior if has_chunk(x,10) and port_pair(x)==rq_ports]
    cookie_acks=[x for x in prior if has_chunk(x,11) and port_pair(x)==rs_ports]
    if (len(initiations)>16 or len(acknowledgements)>16 or
            len(echoes)>24 or len(cookie_acks)>24):
        result['state']='CANDIDATE_BUDGET_EXCEEDED'
        return result
    rq_tag=val(req,'sctp.verification_tag')
    rs_tag=val(rsp,'sctp.verification_tag')
    cookie_ids=set()
    aligned=0
    aligned_supported=0
    consistent=0
    for i in initiations:
        it=stamp(i)
        for a in acknowledgements:
            at=stamp(a)
            if it is None or at is None or not it<at<rq_t:
                continue
            i_tag=val(i,'sctp.init_initiate_tag')
            a_tag=val(a,'sctp.initack_initiate_tag')
            if not (i_tag is not None and a_tag is not None and 0<i_tag<=0xffffffff
                    and 0<a_tag<=0xffffffff
                    and val(i,'sctp.verification_tag')==0
                    and val(a,'sctp.verification_tag')==i_tag
                    and rq_tag==a_tag and rs_tag==i_tag):
                continue
            consistent+=1
            i_ip, a_ip = addr(i), addr(a)
            if not (i_ip and a_ip and rq_ip and rs_ip
                    and i_ip==rq_ip and a_ip==rs_ip):
                continue
            aligned+=1
            candidates=set()
            for e in echoes:
                et=stamp(e)
                if (et is None or not at<et<rq_t or addr(e)!=i_ip
                        or val(e,'sctp.verification_tag')!=a_tag):
                    continue
                for c in cookie_acks:
                    ct=stamp(c)
                    if (ct is None or not et<ct<rq_t or addr(c)!=a_ip
                            or val(c,'sctp.verification_tag')!=i_tag):
                        continue
                    ef, cf = val(e,'frame.number'), val(c,'frame.number')
                    if ef is not None and cf is not None:
                        candidates.add((ef,cf))
            if candidates:
                aligned_supported+=1
                cookie_ids.update(candidates)
    result.update(tag_consistent_candidates=consistent,
                  data_address_aligned_candidates=aligned,
                  data_aligned_candidates_with_ordered_cookie=aligned_supported,
                  ordered_cookie_packet_pairs_for_aligned_candidates=len(cookie_ids),
                  data_aligned_candidate_one_cookie_packet_pair=(aligned==1 and
                      aligned_supported==1 and len(cookie_ids)==1))
    if not consistent:
        result['state']='NO_TAG_CONSISTENT_HANDSHAKE'
    elif not aligned:
        result['state']='NO_DATA_ADDRESS_ALIGNED_HANDSHAKE'
    elif aligned>1:
        result['state']='MULTIPLE_DATA_ALIGNED_CANDIDATES'
    elif not aligned_supported:
        result['state']='ALIGNED_HANDSHAKE_WITHOUT_ORDERED_COOKIE'
    elif len(cookie_ids)>1:
        result['state']='ALIGNED_HANDSHAKE_MULTIPLE_COOKIE_EXCHANGES'
    else:
        result['state']='ALIGNED_TAG_AND_COOKIE_CANDIDATE_NOT_ASSOCIATION_PROOF'
    return result


def evaluate(rows):
    return {'schema':'l3-r40-historical-aligned-cookie-ppid-v5',
            'source':'HISTORICAL_LOCAL_PCAP_ONLY',
            'read_only':True,'captures_started':0,'journal_writes':0,
            'kubernetes_mutations':0,'recovery':'DISABLED',
            'protocols':{item[0]:qualify(rows,*item) for item in SPEC},
            'protocol_setup_authenticated':False,
            'note':'One matching candidate is not an authenticated SCTP association or completed 3GPP setup.'}


def load_v1():
    if V1.is_symlink() or not V1.is_file() or not stat.S_ISREG(V1.stat().st_mode):
        raise RuntimeError('V1_UNAVAILABLE')
    raw=V1.read_bytes()
    if len(raw)>65536 or hashlib.sha256(raw).hexdigest()!=V1_SHA256:
        raise RuntimeError('V1_PIN_MISMATCH')
    spec=importlib.util.spec_from_file_location('l3_r40_v1_pinned',V1)
    if spec is None or spec.loader is None:
        raise RuntimeError('V1_IMPORT_FAILED')
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Tests(unittest.TestCase):
    @staticmethod
    def row(n,t,s,d,sp,dp,tag=0,chunk='',init='',ack='',pdu='',code='',ppid='60'):
        return {'frame.number':str(n),'frame.time_relative':str(t),
                'ip.src':s,'ip.dst':d,'sctp.srcport':str(sp),'sctp.dstport':str(dp),
                'sctp.verification_tag':str(tag),'sctp.chunk_type':str(chunk),
                'sctp.init_initiate_tag':str(init),'sctp.initack_initiate_tag':str(ack),
                'sctp.data_payload_proto_id':str(ppid),'ngap.NGAP_PDU':str(pdu),
                'ngap.procedureCode':str(code)}
    def sample(self, cookie=True, second_cookie=False, wrong_addr=False, wrong_ppid=False):
        r=self.row(117,20,'A','B',50031,38412,222,pdu=0,code=21,ppid='61' if wrong_ppid else '60')
        s=self.row(121,21,'C','A',38412,50031,111,pdu=1,code=21)
        i=self.row(1,1,'A','B',50031,38412,0,chunk=1,init=111)
        a=self.row(2,2,'D' if wrong_addr else 'C','A',38412,50031,111,chunk=2,ack=222)
        d={1:i,2:a,117:r,121:s}
        if cookie:
            d[3]=self.row(3,3,'A','B',50031,38412,222,chunk=10)
            d[4]=self.row(4,4,'D' if wrong_addr else 'C','A',38412,50031,111,chunk=11)
        if second_cookie:
            d[5]=self.row(5,5,'A','B',50031,38412,222,chunk=10)
            d[6]=self.row(6,6,'C','A',38412,50031,111,chunk=11)
        return d
    def ng(self,d):return evaluate(d)['protocols']['NGAP']
    def test_simple_ordered_cookie(self):
        x=self.ng(self.sample())
        self.assertEqual(x['state'],'ALIGNED_TAG_AND_COOKIE_CANDIDATE_NOT_ASSOCIATION_PROOF')
        self.assertEqual(x['data_aligned_candidates_with_ordered_cookie'],1)
        self.assertEqual(x['ordered_cookie_packet_pairs_for_aligned_candidates'],1)
        self.assertFalse(x['f1ap_ngap_procedure_authenticated'])
    def test_absent_cookie(self):
        x=self.ng(self.sample(cookie=False));self.assertEqual(x['data_aligned_candidates_with_ordered_cookie'],0)
    def test_wrong_address(self):
        x=self.ng(self.sample(wrong_addr=True));self.assertEqual(x['data_address_aligned_candidates'],0)
    def test_ppid_mismatch_rejected(self):
        x=self.ng(self.sample(wrong_ppid=True));self.assertEqual(x['state'],'SETUP_FIELDS_OR_PPID_INCONSISTENT')
    def test_repeated_cookie_is_counted(self):
        x=self.ng(self.sample(second_cookie=True))
        self.assertGreater(x['ordered_cookie_packet_pairs_for_aligned_candidates'],1)
        self.assertFalse(x['data_aligned_candidate_one_cookie_packet_pair'])
    def test_count_no_raw_private_values(self):
        x=json.dumps(evaluate(self.sample()))
        for secret in ('"A"','"B"','"C"','"222"','"111"'):
            self.assertNotIn(secret,x)
    def test_missing(self):
        self.assertEqual(self.ng({})['state'],'SETUP_FRAME_MISSING')
    def test_wrong_frame_order(self):
        d=self.sample();d[121]['frame.time_relative']='19'
        self.assertEqual(self.ng(d)['state'],'SETUP_FIELDS_OR_PPID_INCONSISTENT')
    def test_chunk_parse(self):
        self.assertTrue(has_chunk({'sctp.chunk_type':'0x0a,11'},10))
    def test_bounded_multiaddr_is_unavailable(self):
        self.assertIsNone(addr({'ip.src':'A,B','ip.dst':'C,D'}))
    def test_tag_mismatch_not_consistent(self):
        d=self.sample();d[117]['sctp.verification_tag']='999'
        self.assertEqual(self.ng(d)['tag_consistent_candidates'],0)
    def test_expected_ppids(self):
        self.assertEqual({x[0]:x[4] for x in SPEC},{'NGAP':60,'F1AP':62})
    def test_f1ap_ppid_62_and_mismatch(self):
        d=self.sample()
        for row in d.values():
            row['sctp.data_payload_proto_id']='62'
        d[117]['f1ap.F1AP_PDU']='0'
        d[117]['f1ap.procedureCode']='1'
        d[121]['f1ap.F1AP_PDU']='1'
        d[121]['f1ap.procedureCode']='1'
        x=qualify(d,'F1AP',117,121,1,62,'f1ap.F1AP_PDU','f1ap.procedureCode')
        self.assertTrue(x['request_ppid_expected'] and x['response_ppid_expected'])
        d[121]['sctp.data_payload_proto_id']='60'
        x=qualify(d,'F1AP',117,121,1,62,'f1ap.F1AP_PDU','f1ap.procedureCode')
        self.assertEqual(x['state'],'SETUP_FIELDS_OR_PPID_INCONSISTENT')


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    g=p.add_mutually_exclusive_group(required=True)
    g.add_argument('--self-test',action='store_true')
    g.add_argument('--verify-v1',action='store_true')
    g.add_argument('--inspect-existing',action='store_true')
    args=p.parse_args(argv)
    if args.self_test:
        test=unittest.defaultTestLoader.loadTestsFromTestCase(Tests)
        r=unittest.TextTestRunner(verbosity=0).run(test)
        if not r.wasSuccessful() or r.testsRun!=13:return 1
        print('L3_R40_V5_OFFLINE_SELF_TEST=PASS (13 cases)')
        return 0
    if Path.cwd().resolve()!=REPO or not (REPO/'.git').is_dir():
        print('L3_R40_V5=BLOCKED: Run from Dell repository root',file=sys.stderr)
        return 2
    try:
        module=load_v1()
        if args.verify_v1:
            print('L3_R40_V5_PINNED_V1_INTEGRITY=PASS; PCAP_NOT_READ')
            return 0
        report=evaluate(module.extract(PCAP))
        print(json.dumps(report,indent=2,sort_keys=True,allow_nan=False))
        print('L3_R40_V5_HISTORICAL_ALIGNED_COOKIE_PROBE=COMPLETE')
        return 0
    except (OSError,RuntimeError,TypeError,ValueError,KeyError,UnicodeError,ImportError):
        print('L3_R40_V5=BLOCKED: Pinned source or bounded PCAP extraction unavailable',file=sys.stderr)
        return 2

if __name__=='__main__':
    raise SystemExit(main())
