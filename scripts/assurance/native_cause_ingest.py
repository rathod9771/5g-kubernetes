"""Dell-only hybrid Layer 3 cause ingestion: 3GPP + original infrastructure rules.

Live mode observes *only* already-running CU-DU and CU-AMF SCTP associations.
TShark emits minimal numeric fields straight to a bounded subprocess pipe;
no raw packet, NAS payload, subscriber identifier, pcap or field-row file is kept.
The existing six-rule evaluator remains authoritative. An F1/NG Cause IE is
protocol evidence, NOT evidence that a pod is down or an SCTP link is lost.

The selected numeric ASN.1 ENUMERATED values are mapped only where the
value/group pair has been reviewed against TS 38.473 / 38.413. All other
values are left UNMAPPED, never guessed. NAS 5GMM cause input is supported
only through an OFFLINE, explicitly untrusted, identifier-free record file.

No fault injection, kubectl write, VM, namespace, branch, restart, or recovery.
"""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import ipaddress
import json
import math
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import time

from . import sctp_metadata_probe as probe
from .hybrid_root_cause import combine
from .research_faults import evaluate
from .threegpp_traceability import classify_case

REPO = Path('/home/administrator/rajdeep/dell-fresh-installer')
EVIDENCE = Path('evidence/layer3-six-scenarios')
FIELDS = (
    'frame.time_epoch', 'ip.src', 'ip.dst', 'sctp.srcport', 'sctp.dstport',
    'sctp.data_payload_proto_id', 'sctp.data_tsn',
    'f1ap.F1SetupFailure_element', 'ngap.NGSetupFailure_element',
    'f1ap.Cause', 'f1ap.radioNetwork', 'f1ap.transport', 'f1ap.protocol', 'f1ap.misc',
    'ngap.Cause', 'ngap.radioNetwork', 'ngap.transport', 'ngap.protocol', 'ngap.misc', 'ngap.nas',
)
GROUPS = ('radioNetwork', 'transport', 'protocol', 'misc')
MAX_OUTPUT = 192 * 1024
MAX_FILE = 64 * 1024
MAX_RECORDS = 24

# Only verified group/value combinations. These are ASN.1 ENUMERATED values,
# not 5GMM cause octets or NGAP/F1AP Cause CHOICE indices. Never conflate them.
ENUM_TO_CAUSE = {
    ('F1AP', 'radioNetwork', 11): 'cell-not-available',
    ('F1AP', 'radioNetwork', 17): 'plmn-not-served-by-the-gnb-cu',
    ('F1AP', 'transport', 0): 'transport-resource-unavailable',
    ('F1AP', 'protocol', 4): 'semantic-error',
    ('F1AP', 'misc', 0): 'control-processing-overload',
    ('F1AP', 'misc', 2): 'hardware-failure',
    ('NGAP', 'transport', 0): 'transport-resource-unavailable',
    ('NGAP', 'protocol', 4): 'semantic-error',
    ('NGAP', 'misc', 0): 'control-processing-overload',
    ('NGAP', 'misc', 2): 'hardware-failure',
    ('NGAP', 'misc', 4): 'unknown-plmn-or-snpn',
}

class CauseIngestError(ValueError):
    """Fail-closed invalid/ambiguous source or metadata."""


def _single_number(value, upper=2**32-1):
    if not isinstance(value, str) or not 1 <= len(value) <= 20 or ',' in value:
        return None
    if not value.isascii() or not value.isdecimal():
        return None
    n = int(value)
    return n if 0 <= n <= upper else None


def _cause_record(protocol, group, val):
    name = ENUM_TO_CAUSE.get((protocol, group, val))
    if name is None:
        return None
    return {'schema': 1, 'provenance': 'UNTRUSTED_SANITIZED_METADATA',
            'protocol': protocol,
            'message': 'F1_SETUP_FAILURE' if protocol == 'F1AP' else 'NG_SETUP_FAILURE',
            'cause_group': group, 'cause': name}


def parse_rows(rows, ips, *, time_bounds=None):
    """Bounded, PII-free live dissector-row aggregation (never serialize rows)."""
    if not isinstance(ips, dict) or set(ips) != {'cu','du','amf'}:
        raise CauseIngestError('Expected exact CU/DU/AMF endpoints')
    if len(set(ips.values())) != 3:
        raise CauseIngestError('Duplicate endpoints')
    for ip in ips.values():
        if type(ip) is not str:
            raise CauseIngestError('Invalid endpoint address')
        address = ipaddress.IPv4Address(ip)
        if not address.is_private or address.is_loopback or address.is_link_local:
            raise CauseIngestError('Unsafe endpoint address')
    if time_bounds is not None:
        if (type(time_bounds) not in (tuple, list) or len(time_bounds)!=2 or
            any(type(t) not in (float,int) or not math.isfinite(t) for t in time_bounds) or
            time_bounds[1] < time_bounds[0]):
            raise CauseIngestError('Invalid freshness bounds')
    count = Counter()
    mapped = Counter()
    seen = set()
    cases = []
    if not isinstance(rows, (tuple,list)) or len(rows) > 500:
        raise CauseIngestError('Unbounded capture lines')
    for line in rows:
        if type(line) is not str or len(line) > 2048:
            count['invalid_or_ambiguous_rows'] += 1
            continue
        fields = line.rstrip('\r\n').split('\t')
        if len(fields) != len(FIELDS):
            count['invalid_or_ambiguous_rows'] += 1
            continue
        t, src, dst, srcport, dstport, ppid, tsn, f1_failure, ng_failure, f1_choice, *rest = fields
        f1groups = rest[:4]
        ng_choice = rest[4]
        nggroups = rest[5:]
        if len(nggroups) != 5:
            count['invalid_or_ambiguous_rows'] += 1
            continue
        try:
            ipaddress.IPv4Address(src); ipaddress.IPv4Address(dst)
            when = float(t)
        except (ValueError, OverflowError):
            count['invalid_or_ambiguous_rows'] += 1
            continue
        if not math.isfinite(when) or not 946684800 <= when <= 4102444800:
            count['invalid_or_ambiguous_rows'] += 1
            continue
        if time_bounds is not None and not time_bounds[0] <= when <= time_bounds[1]:
            count['stale_or_future_frames_rejected'] += 1
            continue
        ps = (_single_number(srcport, 65535),_single_number(dstport, 65535))
        if (src==ips['cu'] and dst==ips['du'] and 38472 in ps and
            _single_number(ppid, 2**32-1)==62):
            protocol='F1AP'; label=f1_failure; wrong_label=ng_failure
            choice=f1_choice; grpnames=GROUPS; grpvals=f1groups
        elif (src==ips['amf'] and dst==ips['cu'] and 38412 in ps and
              _single_number(ppid,2**32-1)==60):
            protocol='NGAP'; label=ng_failure; wrong_label=f1_failure
            choice=ng_choice; grpnames=GROUPS+('nas',); grpvals=nggroups
        else:
            count['out_of_scope_or_non_failure_frames'] += 1
            continue
        count['correct_endpoint_ppid_frames'] += 1
        if not label or wrong_label:
            count['frames_without_single_expected_failure_marker'] += 1
            continue
        # Label is a display marker and may contain a version-dependent text,
        # never reuse its contents (they are not proof or a cause value).
        if len(label) > 64 or ',' in label or '\t' in label:
            count['invalid_or_ambiguous_rows'] += 1
            continue
        if choice and _single_number(choice,255) is None:
            count['invalid_or_ambiguous_rows'] += 1
            continue
        tsn_num = _single_number(tsn)
        matches = [(k,_single_number(v,255)) for k,v in zip(grpnames,grpvals) if v]
        if tsn_num is None or len(matches) != 1 or matches[0][1] is None:
            count['missing_or_ambiguous_cause_ie'] += 1
            continue
        group, value = matches[0]
        fingerprint = (protocol,src,dst,tsn_num,group,value)
        if fingerprint in seen:
            count['duplicates_ignored'] += 1
            continue
        seen.add(fingerprint)
        count['decoded_setup_failure_cause_frames'] += 1
        normalized = _cause_record(protocol, group, value)
        if normalized is None:
            count['unmapped_enum_values'] += 1
            continue
        classified = classify_case(normalized)
        if classified['mapping'] != 'STANDARD_3GPP_CAUSE':
            count['unsupported_mappings'] += 1
            continue
        mapped[(protocol,classified['cause_label'])] += 1
        if len(cases) < MAX_RECORDS:
            cases.append(normalized)
        else:
            count['cause_record_cap_exceeded'] += 1
    return {
        'counts': dict(sorted(count.items())),
        'mapped_cause_counts': {
            protocol: {name: n for (p,name), n in sorted(mapped.items()) if p==protocol}
            for protocol in ('F1AP','NGAP')
        },
        'source': 'PASSIVE_TSHARK_DECODE_UNAUTHENTICATED',
        'nas_causes_observed': 0,
        'cause_records': cases,    # internal: only allowlisted identifiers, no raw rows
        'raw_packet_or_subscriber_data_retained': False,
        'native_root_cause_proven': False,
    }


def validate_fields():
    """TShark empty-PCAP field registration, no traffic and no root."""
    binary=shutil.which('tshark')
    if not binary:
        raise CauseIngestError('TShark not installed')
    pcap=struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1)
    cmd=[binary,'-n','-r','-','-T','fields'] + [x for field in FIELDS for x in ('-e',field)]
    try:
        result=subprocess.run(cmd,input=pcap,stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE,timeout=12,check=False)
    except (OSError,subprocess.TimeoutExpired) as exc:
        raise CauseIngestError('Local TShark validation unavailable') from None
    if result.returncode or result.stdout or len(result.stderr)>8192:
        raise CauseIngestError('Unsupported local TShark field(s) or empty-PCAP validation')
    return {'status':'TSHARK_CAUSE_FIELDS_VALID','fields_checked':len(FIELDS),
            'capture_attempted':False,'live_mutations':0}


def capture_command(ips, *, seconds, packets, sudo):
    base=probe.capture_command(ips,duration=seconds,max_packets=packets,sudo=sudo)
    i=base.index('-T')
    return base[:i]+['-T','fields','-E','occurrence=a','-E','aggregator=,']+[x for field in FIELDS for x in ('-e',field)]


def live_once(*, seconds=25, packets=150, sudo=False, collector=None, runner=None, clock=time.time):
    """Passive bounded observation followed by existing read-only six-scenario diagnosis.

    No output is saved by default. No raw capture is ever written to disk.
    """
    ips=probe.endpoints()
    validate_fields()
    cmd=capture_command(ips,seconds=seconds,packets=packets,sudo=sudo)
    started=clock()
    run=runner or subprocess.run
    try:
        proc=run(cmd,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                 stderr=subprocess.PIPE,timeout=seconds+20,check=False)
    except (OSError,subprocess.TimeoutExpired) as exc:
        raise CauseIngestError('Bounded passive capture unavailable') from None
    finished=clock()
    if proc.returncode or len(proc.stdout)>MAX_OUTPUT:
        raise CauseIngestError('Passive cause metadata capture unavailable/oversized')
    try:
        rows=proc.stdout.decode('utf-8','strict').splitlines()
    except UnicodeDecodeError as exc:
        raise CauseIngestError('Nontext TShark metadata rejected') from exc
    observation=parse_rows(rows,ips,time_bounds=(started-5,finished+5))
    if collector is None:
        from .native_dell_observer import collect, ReadOnlyKubectl
        current=collect(ReadOnlyKubectl())
    else:
        current=collector()
    if not isinstance(current,dict) or current.get('live_mutations')!=0:
        raise CauseIngestError('Expected read-only Dell observer')
    diagnosis=evaluate(current['evidence'],now=clock())
    merged=combine(diagnosis,observation['cause_records'],origin='LIVE_READ_ONLY')
    # There is no UEs/NAS traffic generation and no cryptographic source attestation.
    return {
        'schema':1,'mode':'DELL_LIVE_PASSIVE_CAUSE_HYBRID',
        'observed_at_utc':datetime.now(timezone.utc).isoformat(),
        'capture_duration_requested_seconds':seconds,
        'cause_observations':{k:v for k,v in observation.items() if k!='cause_records'},
        'hybrid_diagnosis':merged,
        'source_authenticated':False,'nas_registration_verified':False,
        'live_native_faults_qualified':0,'autonomous_recovery':'DISABLED',
        'live_mutations':0,
        'note':'Packet dissector labels are passive evidence only. Neither a Cause IE nor a missing PDU proves a root cause or authorizes recovery.',
    }


def _record_to_case(record):
    if not isinstance(record,dict) or set(record)!={'protocol','message','cause','cause_group'} and set(record)!={'protocol','message','cause'}:
        raise CauseIngestError('Strict decoded-record schema required; identifiers forbidden')
    proto=record.get('protocol')
    if proto=='NAS_5GMM' and set(record)=={'protocol','message','cause'}:
        return {'schema':1,'provenance':'UNTRUSTED_SANITIZED_METADATA', **record}
    if proto in ('F1AP','NGAP') and set(record)=={'protocol','message','cause','cause_group'}:
        return {'schema':1,'provenance':'UNTRUSTED_SANITIZED_METADATA', **record}
    raise CauseIngestError('Unsupported protocol/cause field combination')


def offline_file(path):
    """Optional sanitized offline NAS + F1AP + NGAP cause assertions with evidence.

    File-origin data is never considered authenticated, even if provenance says live.
    """
    if not isinstance(path,Path) or path.is_symlink() or not path.is_file() or path.stat().st_size>MAX_FILE:
        raise CauseIngestError('Refusing unsafe or oversized offline input')
    try:
        payload=json.loads(path.read_bytes())
    except (OSError,UnicodeDecodeError,json.JSONDecodeError) as exc:
        raise CauseIngestError('Invalid offline JSON') from None
    if (not isinstance(payload,dict) or set(payload)!={'schema','mode','evidence','records'} or
        payload['schema']!=1 or payload['mode']!='OFFLINE_UNTRUSTED_CAUSE_RECORDS' or
        not isinstance(payload['records'],list) or len(payload['records'])>MAX_RECORDS):
        raise CauseIngestError('Unsupported offline cause document')
    cases=[_record_to_case(x) for x in payload['records']]
    # Reject all invalid causes as well as unrecognized keys before evaluating.
    for case in cases:
        classify_case(case)
    diagnosis=evaluate(payload['evidence'],now=time.time())
    combined=combine(diagnosis,cases,origin='OFFLINE_UNTRUSTED_INPUT')
    return {'schema':1,'mode':'DELL_OFFLINE_UNTRUSTED_CAUSE_HYBRID',
            'input_record_count':len(cases),'hybrid_diagnosis':combined,
            'source_authenticated':False,'native_faults_qualified':0,
            'autonomous_recovery':'DISABLED','live_mutations':0}


def fixture_demo():
    from .research_faults import _fixture_bundle
    evidence=_fixture_bundle('ngap_loss')
    cases=[_cause_record('NGAP','misc',4),_cause_record('F1AP','radioNetwork',17),
           {'schema':1,'provenance':'OFFLINE_FIXTURE','protocol':'NAS_5GMM',
            'message':'REGISTRATION_REJECT','cause':11}]
    diag=evaluate(evidence,now=2_000_000_000.)
    combined=combine(diag,cases,origin='OFFLINE_FIXTURE')
    return {'mode':'OFFLINE_CAUSE_INGEST_FIXTURE','standard_cause_records':len(cases),
            'hybrid_diagnosis':combined,'provenance':'SIMULATED',
            'live_faults_qualified':0,'live_mutations':0,'autonomous_recovery':'DISABLED'}


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    choices=parser.add_mutually_exclusive_group(required=True)
    choices.add_argument('--validate-fields',action='store_true')
    choices.add_argument('--live-once',action='store_true')
    choices.add_argument('--offline-input',type=Path)
    choices.add_argument('--fixture-demo',action='store_true')
    parser.add_argument('--sudo-capture',action='store_true')
    parser.add_argument('--seconds',type=int,default=25)
    parser.add_argument('--max-packets',type=int,default=150)
    args=parser.parse_args(argv)
    try:
        if args.sudo_capture and not args.live_once:
            raise CauseIngestError('sudo capture allowed only in --live-once')
        if args.live_once or args.validate_fields:
            if os.geteuid()==0:
                raise CauseIngestError('Run as normal user, not root')
        if args.validate_fields:
            report=validate_fields()
        elif args.fixture_demo:
            report=fixture_demo()
        elif args.offline_input:
            report=offline_file(args.offline_input)
        else:
            report=live_once(seconds=args.seconds,packets=args.max_packets,sudo=args.sudo_capture)
    except (CauseIngestError,RuntimeError,ValueError,KeyError,TypeError,OSError) as exc:
        print(json.dumps({'status':'UNAVAILABLE','reason':type(exc).__name__,
                          'live_mutations':0,'autonomous_recovery':'DISABLED'}))
        return 2
    print(json.dumps(report,indent=2,sort_keys=True,allow_nan=False))
    return 0

if __name__=='__main__':
    sys.exit(main())
