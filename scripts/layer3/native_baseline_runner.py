"""Disposable C-RAN control-plane trial; no routes or shared Core access.
Only allowlisted logs and decoded protocol metadata are retained.
"""
import os,pathlib,json,time,subprocess,selectors,resource,signal,socket,re,hashlib,sys
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from scripts.layer3.disposable_runtime import (
    NATIVE_BASELINE_CAPTURE_SECONDS, NATIVE_BASELINE_ENDPOINT_SECONDS, NATIVE_BASELINE_RUNNER_SECONDS,
    NATIVE_ALARM_PHASES, NATIVE_ROLLING_FILES, NATIVE_ROLLING_PHASES, NATIVE_ROLLING_TAPS, measured_upf_alarm_plan, reviewed_upf_runtime_plan,
)
from scripts.layer3.native_capture_health import capture_health
from scripts.layer3.native_packet_export import CAPTURES, correlate_echoes, decode_capture
from scripts.layer3.native_probe_ledger import ProbeLedger, Segment
from scripts.layer3.native_overlap_evidence import (
    CAPTURE_FILES as NATIVE_OVERLAP_FILES, PROCESSES as NATIVE_OVERLAP_PROCESSES,
    FILTERS as NATIVE_OVERLAP_FILTERS, verify_overlap,
)
from decimal import Decimal
from scripts.layer3.fixture_user_plane import current_ue_interface
from scripts.layer3.native_mongo_seed import bson
from scripts.layer3.native_application import Source, Transport, association, verify
from scripts.layer3.native_hooks.channel import ReplacementReceipts, StateChannel, amf_connection_matches
from scripts.layer3.native_hooks.ue_identity import cell_handle, subscriber_handle
from scripts.layer3.native_sctp import Endpoint, collect
from scripts.layer3.native_ue_observer import (
    ContextSample, CoreUe, ForwardingWindow, NetworkBinding, PduContext, RanUe, UeObserver,
    project_connected_path, project_network_context, validate_retained_owner, verify_pfcp_owner, wire_ngap_pair,
)

SRS = 'srsran-11c9bbabb69873752500d676f55e0034f6caa5c5'
CORE = 'open5gs-v2.7.2'
OAI = 'oai-31eb466a7d598a7f0a8850b0a7405dca16290b9a'
OWNER_ROLES = {
    'cu-ngap': ('cu', 'STATE', SRS),
    'amf-ngap': ('amf', 'STATE', CORE),
    'cu-f1ap': ('cu', 'F1_STATE', SRS),
    'du-f1ap': ('du', 'F1_STATE', SRS),
    'du-cell': ('du', 'STATE', SRS),
    'cu-ue-ran-id': ('cu', 'CU_UE_RAN_ID', SRS),
    'cu-ue-amf-id': ('cu', 'CU_UE_AMF_ID', SRS),
    'cu-ue-rrc': ('cu', 'CU_UE_RRC', SRS),
    'amf-ue-ran-id': ('amf', 'AMF_UE_RAN_ID', CORE),
    'amf-ue-amf-id': ('amf', 'AMF_UE_AMF_ID', CORE),
    'amf-ue-registration': ('amf', 'AMF_REG_STATE', CORE),
    'amf-ue-cm': ('amf', 'AMF_CM_STATE', CORE),
    'smf-pdu-state': ('smf', 'SMF_SESSION', CORE),
    'smf-pdu-psi': ('smf', 'SMF_PSI', CORE),
    'smf-local-seid': ('smf', 'SMF_LOCAL_SEID', CORE),
    'smf-peer-seid': ('smf', 'SMF_PEER_SEID', CORE),
    'ue-rrc': ('ue', 'RRC_STATE', OAI),
    'ue-nas': ('ue', 'NAS_STATE', OAI),
}

def collect_owner_binding(rows, restart_at=None, *, anchor=None, checked_since=None):
    # Capture only Initial Context Setup for the current phase. Release rows
    # remain available to the final verifier and never authenticate ownership.
    setup = [row for row in rows if row.get('ngap.procedureCode') == '14']
    ran_id, amf_id = wire_ngap_pair(setup)
    psi, = {int(value) for row in rows if row.get('ngap.procedureCode') == '29'
            for value in row.get('ngap.pDUSessionID', '').split(',') if value}
    endpoints = {name: Endpoint.pin(procs[name].pid, executables[name], host_netns=host_netns)
                 for name in ('cu', 'amf', 'smf', 'ue')}

    if anchor is not None and (checked_since is None or restart_at is not None):
        raise ValueError('RETAINED_OWNER_CHECKPOINT_REQUIRED')
    after = checked_since if anchor is not None else restart_at

    def take(role, state, *, peer=None, connection=None):
        name, _, revision = OWNER_ROLES[role]
        receiver, _ = owner_sockets[role]
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            try:
                raw = receiver.recv(256, socket.MSG_PEEK | socket.MSG_DONTWAIT).split()
            except BlockingIOError:
                if role == 'ue-nas':
                    cached = owner_nas_sample.get((endpoints[name], peer, connection))
                    if cached is not None:
                        channel, sample = cached
                        if (sample.state == state and (after is None or sample.observed_at > after)
                                and verify(channel.source, sample, endpoints[name], now=time.time()) == state):
                            return channel, sample
                drain(.02)
                continue
            try:
                actual_peer, actual_connection = int(raw[3]), int(raw[4])
            except (IndexError, ValueError):
                receiver.recv(256, socket.MSG_DONTWAIT)
                continue
            source = Source(role, endpoints[name], 'l3-state-v1',
                            'private-native-owner-channel', experiment, 'ue-context')
            key = (role, endpoints[name], actual_peer, actual_connection)
            channel = owner_channels.get(key)
            if channel is None:
                channel = StateChannel(receiver, source, revision=revision, peer=actual_peer,
                                       connection=actual_connection, host_netns=host_netns)
                owner_channels[key] = channel
            sample = channel.receive()
            if role == 'ue-nas' and sample is not None:
                owner_nas_sample[(endpoints[name], actual_peer, actual_connection)] = (channel, sample)
            if (sample is not None and sample.state == state
                    and (after is None or sample.observed_at > after)
                    and (peer is None or peer == actual_peer)
                    and (connection is None or connection == actual_connection)):
                return channel, sample
        raise ValueError('OWNER_OBSERVATION_MISSING:' + role)

    # The synthetic subscriber tag and full cell handle are independently
    # derived from the private fixture, not chosen from owner telemetry.
    ue_rrc, rrc_sample = take('ue-rrc', 'CONNECTED', peer=0, connection=cell_handle(6733824, '20893'))
    ue_nas, nas_sample = take('ue-nas', 'REGISTERED', peer=0, connection=subscriber_tag)
    with UeObserver(endpoints['ue'], host_netns=host_netns) as observer:
        if anchor is None:
            session = observer.bind((ue_rrc.source, rrc_sample), (ue_nas.source, nas_sample), rows)
            owned_path = None
        else:
            # Initial PFCP admission remains required once; the immutable anchor
            # is not replayed as a fresh wire event during continuity checks.
            observer.session = session = anchor.session
            owned_path = observer.observe_owned_path()
    after = max(after or 0, session.response_at)
    cu_ran, _ = take('cu-ue-ran-id', 'BOUND', connection=ran_id)
    cu_amf, _ = take('cu-ue-amf-id', 'BOUND', peer=cu_ran.peer, connection=amf_id)
    _, cu_state = take('cu-ue-rrc', 'CONNECTED', peer=cu_ran.peer,
                       connection=cell_handle(6733824, '20893'))
    amf_reg, registration = take('amf-ue-registration', 'REGISTERED', peer=subscriber_tag)
    _, cm = take('amf-ue-cm', 'CONNECTED', peer=subscriber_tag, connection=amf_reg.connection)
    amf_ran, _ = take('amf-ue-ran-id', 'BOUND', peer=amf_reg.connection, connection=ran_id)
    amf_amf, _ = take('amf-ue-amf-id', 'BOUND', peer=amf_reg.connection, connection=amf_id)
    smf_state, pdu = take('smf-pdu-state', 'ESTABLISHED', peer=subscriber_tag)
    take('smf-pdu-psi', 'BOUND', peer=smf_state.connection, connection=psi)
    local, _ = take('smf-local-seid', 'BOUND', peer=smf_state.connection)
    remote, _ = take('smf-peer-seid', 'BOUND', peer=smf_state.connection)
    ran = RanUe(endpoints['cu'], cu_ran.peer, cell_handle(6733824, '20893'), ran_id, amf_id)
    amf = CoreUe(endpoints['amf'], amf_reg.connection, ran_id, amf_id, subscriber_tag)
    smf = PduContext(endpoints['smf'], smf_state.connection, subscriber_tag,
                     psi, local.connection, remote.connection, session.address)
    binding = NetworkBinding(experiment, endpoints['ue'], ran, amf, smf, session)
    samples = [ContextSample(experiment, ran, cu_state.observed_at, cu_state.state),
               ContextSample(experiment, amf, min(registration.observed_at, cm.observed_at),
                             registration.state, cm.state),
               ContextSample(experiment, smf, pdu.observed_at, pdu.state)]
    current = [Endpoint.pin(endpoints[name].pid, executables[name], host_netns=host_netns)
               for name in ('cu', 'amf', 'smf')]
    states = project_network_context(binding, session, samples, current_endpoints=current, now=time.time())
    if states != {'rrc': 'CONNECTED', 'registration': 'REGISTERED',
                  'connection': 'CONNECTED', 'pdu_current': 'ESTABLISHED'}:
        raise ValueError('OWNER_JOIN_NOT_HEALTHY')
    if anchor is None:
        if not verify_pfcp_owner(session, smf, rows, now=time.time()):
            raise ValueError('OWNER_PFCP_SEIDS_UNVERIFIED')
    else:
        validate_retained_owner(anchor, binding, owned_path, rows,
                                checked_since=checked_since, now=time.time())
    channels = {ran: {'cu-ue-ran-id': cu_ran, 'cu-ue-amf-id': cu_amf},
                amf: {'amf-ue-ran-id': amf_ran, 'amf-ue-amf-id': amf_amf},
                smf: {'smf-pdu-state': smf_state}}
    return binding, samples, current, channels


def qualify_healthy():
    from scripts.layer3.runtime_protocol_evidence import assess, verify_interfaces

    if not assess(first_phase, user_plane_interface_verified=verify_interfaces(
            json.loads((trial/'user-plane-interfaces.json').read_text())))['all_required_protocol_evidence']:
        raise ValueError('HEALTHY_PROTOCOL_ADMISSION_FAILED')
    pins = {name: Endpoint.pin(procs[name].pid, executables[name], host_netns=host_netns)
            for name in ('cu', 'du', 'amf')}

    def current(role, name, peer, association_id, kernel=None):
        receiver, _ = owner_sockets[role]
        deadline = time.monotonic()+2.5
        source = Source(role, pins[name], 'l3-state-v1',
                        'private-native-evidence', experiment, association_id)
        while time.monotonic() < deadline:
            try:
                handle = int(receiver.recv(256, socket.MSG_PEEK|socket.MSG_DONTWAIT).split()[4])
            except BlockingIOError:
                drain(.02)
                continue
            except (IndexError, ValueError):
                receiver.recv(256, socket.MSG_DONTWAIT)
                continue
            if (kernel is not None and not amf_connection_matches(handle,kernel,pins[name],now=time.time())
                    or kernel is None and handle != 0):
                receiver.recv(256, socket.MSG_DONTWAIT)
                continue
            channel = owner_channels.setdefault(
                (role, pins[name], peer, handle),
                StateChannel(receiver, source, revision=OWNER_ROLES[role][2],
                             peer=peer, connection=handle, host_netns=host_netns))
            sample = channel.receive()
            if sample is not None:
                return source, sample, pins[name]
        raise ValueError('HEALTHY_SOURCE_MISSING:'+role)

    checks = {}
    for label, names, addresses, port, roles in (
        ('ngap', ('cu','amf'), ('127.0.0.3','127.0.0.5'), 38412,
         (('cu-ngap','cu',0),('amf-ngap','amf',411))),
        ('f1ap', ('du','cu'), ('127.0.0.4','127.0.0.3'), 38472,
         (('du-f1ap','du',7),('cu-f1ap','cu',7))),
    ):
        kernel = collect(*(pins[name] for name in names), *addresses, port)
        if kernel['transport'] != 'UP':
            raise ValueError('HEALTHY_TRANSPORT_UNVERIFIED:'+label)
        assoc = ':'.join(str(item['association_id']) for item in kernel['endpoint_associations'])
        peers = [current(*role, assoc, kernel) for role in roles]
        bound = Transport(frozenset(pins[name] for name in names), experiment, assoc,
                          kernel['observed_at'], kernel['transport'])
        checks[label] = association(*peers, transport=bound, now=time.time())
        if checks[label] != 'HEALTHY':
            raise ValueError('HEALTHY_APPLICATION_UNVERIFIED:'+label)
    checks['cell'] = verify(*current('du-cell','du',6733824,'cell-index-0'), now=time.time())
    if checks['cell'] != 'ACTIVE':
        raise ValueError('HEALTHY_CELL_UNVERIFIED')
    (trial/'healthy-admission.json').write_text(json.dumps(checks))


def begin_owner_retirement(rows):
    qualify_healthy()
    original, _, _, channels = collect_owner_binding(rows)
    return ReplacementReceipts(original, channels)


def finish_owner_restoration(receipts, rows, restarted):
    receipts.poll()
    candidate, samples, current, _ = collect_owner_binding(rows, restarted)
    return receipts.reconcile(candidate, candidate.session, samples,
                              current_endpoints=current, now=time.time(),
                              restart_at=restarted, wire_rows=rows)


out=pathlib.Path(os.environ['L3_NATIVE_FIXTURE']).resolve(strict=True)
trial=out/'dell-restoration'
os.umask(0o077)
def check_private_fixture():
    subscriber = trial/'subscriber.PRIVATE.json'
    ue = out/'ue-synthetic.PRIVATE.conf'
    for required in (subscriber, ue, trial/'du.yaml', trial/'cu.yaml', trial/'mongo-data'):
        if not required.exists():
            raise SystemExit('DISPOSABLE_FIXTURE_MISSING:'+required.name)
    for private in (trial, subscriber, ue):
        if private.is_symlink() or private.stat().st_uid != os.getuid() or private.stat().st_mode & 0o077:
            raise SystemExit('DISPOSABLE_FIXTURE_PERMISSIONS')
    try:
        record = json.loads(subscriber.read_text())
        config = ue.read_text()
        def one(name, pattern):
            value, = re.findall(r'^\s*' + name + r'\s*=\s*' + pattern + r';\s*$', config, re.M)
            return value
        imsi = one('imsi', r'"([0-9]{15})"')
        key = one('key', r'"([0-9a-fA-F]{32})"')
        opc = one('opc', r'"([0-9a-fA-F]{32})"')
        service, = record['slice']
        session, = service['session']
        if (record['schema_version'], record['imsi'], record['security']['k'], record['security']['opc'],
            service['sst'], service['sd'], session['name'], session['type']) != (
            1, imsi, key, opc, 1, '010203', 'internet', 3):
            raise ValueError()
        if (one('dnn', r'"([a-z]+)"'), one('nssai_sst', r'([0-9]+)'),
                one('nssai_sd', r'(0x[0-9a-fA-F]+)')) != ('internet', '1', '0x010203'):
            raise ValueError()
        if not imsi.startswith('20893'):
            raise ValueError()
        bson(record)
    except (ValueError, TypeError, KeyError, OSError):
        raise SystemExit('DISPOSABLE_FIXTURE_SCHEMA_MISMATCH') from None
    return imsi


synthetic_imsi = check_private_fixture()
if sys.argv[1:] == ['--fixture-check']:
    print('DISPOSABLE_FIXTURE_PREFLIGHT_PASS')
    raise SystemExit(0)
if sys.argv[1:] not in (['--baseline-only'], ['--extended-owner-qualification'], ['--short-upf-impairment'], ['--qualify-upf-admission'], ['--full-upf-lifecycle']):
    raise SystemExit('BASELINE_ONLY_ARGUMENT_REQUIRED')
qualify_upf_admission = sys.argv[1:] == ['--qualify-upf-admission']
full_upf_lifecycle = sys.argv[1:] == ['--full-upf-lifecycle']
short_impairment = sys.argv[1:] == ['--short-upf-impairment'] or qualify_upf_admission or full_upf_lifecycle
extended_profile = reviewed_upf_runtime_plan() if sys.argv[1:] != ['--baseline-only'] else None
if full_upf_lifecycle:
 extended_profile = measured_upf_alarm_plan()
coverage_seconds = (extended_profile['capture_and_endpoint_minimum_seconds'] if extended_profile
                    else NATIVE_BASELINE_CAPTURE_SECONDS)
runner_seconds = extended_profile['runner_deadline_seconds'] if extended_profile else NATIVE_BASELINE_RUNNER_SECONDS
endpoint_seconds = coverage_seconds if extended_profile else NATIVE_BASELINE_ENDPOINT_SECONDS
unit = os.environ.get('L3_NATIVE_BASELINE_UNIT', '')
cgroup_path = pathlib.Path('/proc/self/cgroup').read_text().strip().split('::', 1)[1]
if (not re.fullmatch(r'dell-native-baseline-[0-9a-f]{16}\.service', unit)
        or pathlib.PurePosixPath(cgroup_path).name != unit
        or not re.fullmatch(r'[0-9a-f]{32}', os.environ.get('INVOCATION_ID', ''))):
    raise SystemExit('NATIVE_BASELINE_SYSTEMD_OWNERSHIP_REQUIRED')
assert os.readlink('/proc/self/ns/net')!=os.environ['L3_HOST_NETNS'];assert socket.if_nameindex()==[(1,'lo')]
os.sched_setaffinity(0,sorted(os.sched_getaffinity(0))[:4]);os.nice(15)
cg=pathlib.Path('/sys/fs/cgroup'+pathlib.Path('/proc/self/cgroup').read_text().strip().split('::',1)[1]);assert (cg/'memory.max').read_text().strip()=='3221225472';assert (cg/'cpu.max').read_text().strip()=='200000 100000';assert (cg/'pids.max').read_text().strip()=='192'
assert os.readlink('/proc/self/ns/mnt')!=os.environ['L3_HOST_MNTNS']
subprocess.run(['mount','--make-rprivate','/'],check=True,timeout=2)
subprocess.run(['mount','-t','tmpfs','-o','size=128M,nodev,nosuid,noexec','tmpfs',str(trial/'mongo-data')],check=True,timeout=2)
start=time.monotonic();procs={};logs={};pending={};decoder=[];sel=selectors.DefaultSelector();reason=None;lifecycle=[];first_phase=None;fault=None;round_number=0;process_cpu={}
core=out/'core-runtime';old=out.parent/'ran'
host_netns = os.environ['L3_HOST_NETNS']
experiment = os.urandom(16).hex()
binding_key = os.urandom(32)
subscriber_tag = subscriber_handle(synthetic_imsi, binding_key)
executables = {name: pathlib.Path(os.environ['L3_EXPERIMENTAL_' + name.upper()]).resolve(strict=True)
               for name in ('cu', 'du', 'amf', 'smf', 'ue')}
owner_sockets, owner_channels = {}, {}
owner_nas_sample = {}
retirement = None
replacement = None
restart_at = None
collecting_replacement = False
protocol_restored = False
fields=['ngap.RAN_UE_NGAP_ID','ngap.AMF_UE_NGAP_ID','ngap.pDUSessionID','pfcp.seqno','pfcp.seid','frame.time_epoch','ip.src','ip.dst','ngap.procedureCode','ngap.initiatingMessage_element','ngap.successfulOutcome_element','ngap.unsuccessfulOutcome_element','f1ap.procedureCode','f1ap.initiatingMessage_element','f1ap.successfulOutcome_element','f1ap.unsuccessfulOutcome_element','nr-rrc.rrcSetup_element','nr-rrc.rrcSetupComplete_element','nas-5gs.mm.message_type','nas-5gs.mm.5gmm_cause','nas-5gs.sm.message_type','tcp.srcport','tcp.dstport','http2.streamid','http2.headers.method','http2.headers.status','http2.headers.path','udp.srcport','udp.dstport','pfcp.msg_type','pfcp.cause','gtp.message','gtp.teid','icmp.type','icmp.seq','pfcp.ue_ip_addr_ipv4']
def line(name,s):
 if name=='seed':return
 if name=='mongo':
  try:
   row=json.loads(s);logs[name].append({'at':row.get('t'),'msg':row.get('msg'),'diagnostic':{k:v for k,v in row.get('attr',{}).items() if k in ['error','errorStr','code','reason']}})
  except (ValueError,TypeError):pass
  if len(logs[name])>200:raise RuntimeError('DATABASE_DIAGNOSTIC_LIMIT')
  return
 s=re.sub(r'\x1b\[[0-9;]*m','',s)
 if (name in NATIVE_OVERLAP_PROCESSES or f'{name}.pcapng' in NATIVE_ROLLING_FILES) and 'Capturing on' in s:
  logs[name].append('CAPTURE_READY')
  return
 if s.lstrip().startswith('<'):return
 if name=='decoder' and '\t' in s:
  cols=s.split('\t');row=dict(zip(fields,cols));uri=row.pop('http2.headers.path','');row['http2.service']=','.join(sorted(set(re.findall(r'/(n[a-z0-9-]+)/v[0-9]+/',uri))));decoder.append(row)
  if len(decoder)>4096:raise RuntimeError('DECODED_METADATA_LIMIT')
  return
 for marker in ['Registration complete','Registration accept','Registration reject','Authentication failure','Authentication success','Security mode complete','Security mode command','NAS_REGISTRATION_ACCEPT','NAS_REGISTRATION_COMPLETE','NAS_SECURITY_MODE_COMMAND','NAS_SECURITY_MODE_COMPLETE','NAS_AUTHENTICATION_REQ','NAS_AUTHENTICATION_RESP','PDU session establishment accept','PDU_SESSION_ESTABLISHMENT_ACCEPT','Deregistration request','Deregistration accept','DEREGISTRATION_REQUEST','DEREGISTRATION_ACCEPT','PDU session release complete']:
  if marker.lower() in s.lower() and 'INVALID-STATE' not in s and 'No Registration' not in s:logs[name].append('PROTOCOL_EVENT: '+marker);return
 for pattern in [r'Cannot discover \[[A-Z]+\]',r'HTTP response error \[[0-9]+\]',r'No (?:AUSF|UDM|UDR|PCF|NSSF)']:
  match=re.search(pattern,s)
  if match:logs[name].append('SBI_DIAGNOSTIC: '+match.group(0));return
 if re.search(r'krrc|kgnb|knas|kamf|kenc|kint|security.*payload|guti|tmsi|imei|imsi|supi|suci|\bkey\b|opc|\brand\b|autn|token|uicc|authentication|PRIVATE',s,re.I):
  site=re.search(r'\(\.\./[a-zA-Z0-9_./-]+:[0-9]+\)',s)
  if site and ('ERROR:' in s or 'WARNING:' in s):logs[name].append('REDACTED_DIAGNOSTIC '+site.group(0))
  return
 if s.lstrip().startswith('<'):return
 if name in ('decoder','n4-capture') or (name=='du' and s.startswith('>')) or re.search(r'NGAP|NG SETUP|F1Setup|RRC|ZMQ|error|failed|assert|fatal|exception|terminate|bad_alloc|No cell|SSB|PBCH|PRACH|synchronized|RAR-Msg|RA-Msg|server|Connected|listening|SCTP|SA init|sample_rate',s,re.I):logs[name].append(s[:500])
 if len(logs[name])>800:raise RuntimeError('SANITIZED_OUTPUT_LIMIT')
def drain(t=0.05):
 for name,proc in procs.items():
  try:
   stat=pathlib.Path('/proc/'+str(proc.pid)+'/stat').read_text().rsplit(')',1)[1].split()
   process_cpu[name]={'pid':proc.pid,'user_seconds':int(stat[11])/os.sysconf('SC_CLK_TCK'),'system_seconds':int(stat[12])/os.sysconf('SC_CLK_TCK')}
  except (FileNotFoundError,ProcessLookupError):pass
 for key,_ in sel.select(t):
  name,channel=key.data;b=os.read(key.fd,16384)
  if not b:sel.unregister(key.fd);continue
  k=(name,channel);pending[k]=pending.get(k,b'')+b
  if len(pending[k])>65536:raise RuntimeError('LINE_LIMIT')
  lines=pending[k].split(b'\n');pending[k]=lines.pop()
  for s in lines:line(name,s.decode(errors='replace'))
 if retirement is not None and not collecting_replacement:retirement.poll()
 if time.monotonic()-start>runner_seconds:raise RuntimeError('OVERALL_WATCHDOG')
def launch(name,args,libpath,as_mib=512):
 # Extrapolated from the observed RFsim CPU rate over the 172-second
 # coverage period, with headroom. The cgroup quota and watchdog still apply.
 cpu_seconds = {'du':260,'ue':120}.get(name,30) if extended_profile else 30
 def limits():
  resource.setrlimit(resource.RLIMIT_CPU,(cpu_seconds,cpu_seconds))
  resource.setrlimit(resource.RLIMIT_AS,(as_mib*1024**2,as_mib*1024**2))
  resource.setrlimit(resource.RLIMIT_NOFILE,(128,128))
  resource.setrlimit(resource.RLIMIT_CORE,(0,0))
 env={'PATH':'/usr/sbin:/usr/bin:/bin','LANG':'C','HOME':str(trial),'MALLOC_ARENA_MAX':'2','LD_LIBRARY_PATH':libpath}
 fds=[]
 for role,(owner,setting,_) in OWNER_ROLES.items():
  if owner != name:continue
  if role in owner_sockets:
   for sock in owner_sockets[role]:sock.close()
  receiver,sender=socket.socketpair(socket.AF_UNIX,socket.SOCK_DGRAM)
  receiver.setsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED,1)
  owner_sockets[role]=receiver,sender
  env['L3_NATIVE_'+setting+'_FD']=str(sender.fileno())
  fds.append(sender.fileno())
 if fds:env['L3_NATIVE_SUBSCRIBER_BINDING_KEY']=binding_key.hex()
 p=subprocess.Popen(['setpriv','--bounding-set=-sys_nice','--inh-caps=-sys_nice','--ambient-caps=-sys_nice','--no-new-privs']+args,cwd=trial,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True,preexec_fn=limits,pass_fds=tuple(fds))
 procs[name]=p;logs[name]=[]
 for tag,stream in [('out',p.stdout),('err',p.stderr)]:sel.register(stream,selectors.EVENT_READ,(name,tag))
 return p
def wait_ready(name,condition,seconds=4):
 deadline=time.monotonic()+seconds
 while time.monotonic()<deadline:
  drain()
  if procs[name].poll() is not None:raise RuntimeError(name.upper()+'_EXITED')
  if condition():return
 raise RuntimeError(name.upper()+'_READINESS_TIMEOUT')
def tcp(ip,port):
 try:
  with socket.create_connection((ip,port),timeout=.1):return True
 except OSError:return False
def sctp_port(port):
 try:return str(port) in pathlib.Path('/proc/net/sctp/eps').read_text().split()
 except OSError:return False
try:
 launch('mongo',[str(out/'mongo-runtime/mongod'),'--dbpath',str(trial/'mongo-data'),'--bind_ip','127.0.0.1','--port','27017','--wiredTigerCacheSizeGB','0.25','--nojournal','--noscripting','--quiet','--setParameter','diagnosticDataCollectionEnabled=false'],'',2048)
 wait_ready('mongo',lambda:tcp('127.0.0.1',27017),6)
 launch('seed',['python3','-I','-B',str(pathlib.Path(__file__).with_name('native_mongo_seed.py')),str(trial/'subscriber.PRIVATE.json')],'',128)
 until=time.monotonic()+6
 while procs['seed'].poll() is None and time.monotonic()<until:drain()
 if procs['seed'].poll()!=0:raise RuntimeError('SYNTHETIC_DATABASE_SEED_FAILED')
 capture=['tshark','-l','-n','-i','any','-f','sctp port 38412 or sctp port 38472 or tcp port 7777 or udp port 8805 or udp port 2152','-a',f'duration:{coverage_seconds}','-d','tcp.port==7777,http2','-T','fields']
 for f in fields:capture+=['-e',f]
 launch('decoder',capture,'',512)
 wait_ready('decoder',lambda:any('Capturing on' in x for x in logs['decoder']),4)
 cp=str(core/'opt/open5gs/lib/x86_64-linux-gnu')+':'+str(out/'core-needed-libs')
 launch('nrf',[str(core/'opt/open5gs/bin/open5gs-nrfd'),'-c',str(trial/'nrf.yaml')],cp,2048)
 wait_ready('nrf',lambda:tcp('127.0.0.10',7777))
 for nf,ip in [('udr','127.0.0.20'),('udm','127.0.0.12'),('ausf','127.0.0.11'),('pcf','127.0.0.13'),('nssf','127.0.0.14'),('bsf','127.0.0.15')]:
  launch(nf,[str(core/'opt/open5gs/bin'/('open5gs-'+nf+'d')),'-c',str(trial/(nf+'.yaml'))],cp,2048)
  wait_ready(nf,lambda ip=ip:tcp(ip,7777),5)
 launch('upf',['unshare','--net','python3','-I','-B',str(out/'upf-entry.py'),str(trial),str(core/'opt/open5gs/bin/open5gs-upfd'),os.readlink('/proc/self/ns/net')],cp,2048)
 deadline=time.monotonic()+3
 while os.readlink('/proc/'+str(procs['upf'].pid)+'/ns/net')==os.readlink('/proc/self/ns/net'):
  if time.monotonic()>deadline:raise RuntimeError('UPF_NETWORK_NAMESPACE_CREATION_FAILED')
  drain(.02)
 for args in [['ip','link','add','l3-core','type','veth','peer','name','l3-upf'],['ip','link','set','l3-upf','netns',str(procs['upf'].pid)],['ip','addr','add','10.77.0.1/30','dev','l3-core'],['ip','link','set','l3-core','up']]:
  subprocess.run(args,check=True,timeout=2)
 (trial/'upf-net.READY').write_text('PRIVATE_VETH_CONFIGURED')
 wait_ready('upf',lambda:(trial/'upf-namespace.READY').exists(),4)
 launch('n6-endpoint',['unshare','--net','sleep',str(endpoint_seconds)],'',128)
 parent_ns=os.readlink('/proc/self/ns/net')
 upf_ns=(trial/'upf-namespace.READY').read_text().strip()
 if upf_ns in (parent_ns,host_netns) or os.readlink(f'/proc/{procs["upf"].pid}/ns/net') != upf_ns:
  raise RuntimeError('N6_UPF_NAMESPACE_UNVERIFIED')
 wait_ready('n6-endpoint',lambda:os.readlink(f'/proc/{procs["n6-endpoint"].pid}/ns/net') != parent_ns,3)
 dn_pid=procs['n6-endpoint'].pid
 dn_ns=os.readlink(f'/proc/{dn_pid}/ns/net')
 if dn_ns in (parent_ns,host_netns,upf_ns):
  raise RuntimeError('N6_ENDPOINT_NAMESPACE_UNVERIFIED')
 upf_enter=['nsenter','-t',str(procs['upf'].pid),'-n']
 dn_enter=['nsenter','-t',str(dn_pid),'-n']
 def network_command(args):
  subprocess.run(args,check=True,timeout=2)
 network_command(['ip','link','add','l3-n6','type','veth','peer','name','l3-dn'])
 network_command(['ip','link','set','l3-n6','netns',str(procs['upf'].pid)])
 network_command(['ip','link','set','l3-dn','netns',str(dn_pid)])
 for prefix,device,address in [(upf_enter,'l3-n6','192.0.2.1/30'),(dn_enter,'l3-dn','192.0.2.2/30')]:
  network_command(prefix+['ip','link','set','lo','up'])
  network_command(prefix+['ip','address','add',address,'dev',device])
  network_command(prefix+['ip','link','set',device,'up'])
  for family in ('-4','-6'):
   if subprocess.check_output(prefix+['ip',family,'route','show','default'],timeout=2).strip():
    raise RuntimeError('N6_UNEXPECTED_DEFAULT_ROUTE')
 network_command(dn_enter+['ip','route','add','10.45.0.0/24','via','192.0.2.1','dev','l3-dn'])
 network_command(upf_enter+['sysctl','-qw','net.ipv4.ip_forward=1'])
 overlap_specs = (
  ('n3', [], 'l3-core', 'udp port 2152 and host 10.77.0.1 and host 10.77.0.2'),
  ('n6-upf', upf_enter, 'l3-n6', 'icmp and host 192.0.2.2'),
  ('n6-dn', dn_enter, 'l3-dn', 'icmp and host 192.0.2.2'),
 )
 live_records = {}
 live_capture_pins = {}
 def capture_pin(proc):
  root = pathlib.Path('/proc')/str(proc.pid)
  return (proc.pid, root.joinpath('stat').read_text().rsplit(')',1)[1].split()[19],
          os.readlink(root/'ns/net'))
 def start_live_phase(phase):
  for tap, prefix, interface, bpf in overlap_specs:
   name = f'native-{tap}-window-{phase}'
   path = trial/f'{name}.pcapng'
   if path.exists() or path.is_symlink():
    raise RuntimeError('OVERLAP_CAPTURE_PATH_ALREADY_EXISTS:'+name)
   launch(name, prefix+['tshark','-n','-i',interface,'-f',bpf,
                        '-a',f'duration:{NATIVE_BASELINE_CAPTURE_SECONDS}','-c','256','-w',str(path)], '',512)
   wait_ready(name,lambda p=path,n=name:(p.exists() and p.stat().st_size>0
                                     and 'CAPTURE_READY' in logs[n]),4)
   live_capture_pins[name] = capture_pin(procs[name])
   live_records[name] = {'start':time.time()}
 def close_live_phase(phase, *, evaluate=True):
  for tap, _, _, _ in overlap_specs:
   name = f'native-{tap}-window-{phase}'
   proc = procs[name]
   if proc.poll() is not None or capture_pin(proc) != live_capture_pins[name]:
    raise RuntimeError('OVERLAP_CAPTURE_OWNER_CHANGED:'+name)
   # Record the conservative end BEFORE sending the graceful stop signal.
   live_records[name]['end'] = time.time()
   os.killpg(proc.pid,signal.SIGTERM)
   code = proc.wait(timeout=2)
   if not evaluate:
    if code != 0:
     raise RuntimeError('OVERLAP_CAPTURE_STOP_FAILED:'+name)
    continue
   path = trial/f'{name}.pcapng'
   live_records[name]['health'] = capture_health(path,code)
   live_records[name]['rows'] = decode_capture(path,NATIVE_OVERLAP_FILTERS[tap])
 def run_overlap_probes(tag,ue_address):
  for name,args in [
      (f'n6-ue-probe-{tag}',['ping','-n','-c','2','-i','0.2','-W','1','-I',ue_address,'192.0.2.2']),
      (f'n6-dn-probe-{tag}',dn_enter+['ping','-n','-c','2','-i','0.2','-W','1','-I','192.0.2.2',ue_address])]:
   proc=launch(name,args,'',128)
   until=time.monotonic()+4
   while proc.poll() is None and time.monotonic()<until:
    drain()
   if proc.poll()!=0:
    raise RuntimeError(name.upper()+'_FAILED')
 for name,prefix,interface,bpf in [
     ('n3-capture',[],'l3-core','udp port 2152 and host 10.77.0.1 and host 10.77.0.2'),
     ('n6-upf-capture',upf_enter,'l3-n6','icmp and host 192.0.2.2'),
     ('n6-dn-capture',dn_enter,'l3-dn','icmp and host 192.0.2.2')]:
  path=trial/f'{name}.pcapng'
  if path.exists():
   raise RuntimeError('BASELINE_CAPTURE_PATH_ALREADY_EXISTS')
  launch(name,prefix+['tshark','-n','-i',interface,'-f',bpf,
        '-a',f'duration:{NATIVE_BASELINE_CAPTURE_SECONDS}','-c','256','-w',str(path)],'',512)
  wait_ready(name,lambda:path.exists() and path.stat().st_size > 0,4)
 # Capture the exact private N4 leg before SMF can establish any session.
 if (trial/'native-n4.pcapng').exists():
  raise RuntimeError('N4_CAPTURE_PATH_ALREADY_EXISTS')
 launch('n4-capture',['tshark','-n','-i','l3-core','-f',
        'udp port 8805 and host 10.77.0.1 and host 10.77.0.2',
        '-a',f'duration:{NATIVE_BASELINE_CAPTURE_SECONDS}','-c','256','-w',str(trial/'native-n4.pcapng')],'',512)
 wait_ready('n4-capture',lambda:(trial/'native-n4.pcapng').exists() and (trial/'native-n4.pcapng').stat().st_size > 0,4)
 launch('smf',[str(executables['smf']),'-c',str(trial/'smf.yaml')],os.environ.get('L3_EXPERIMENTAL_CORE_LIBS','')+':'+cp,2048)
 wait_ready('smf',lambda:tcp('127.0.0.40',7777),5)
 launch('amf',[str(executables['amf']),'-c',str(trial/'amf.yaml')],os.environ.get('L3_EXPERIMENTAL_CORE_LIBS','')+':'+cp,2048)
 wait_ready('amf',lambda:sctp_port(38412))
 launch('cu',[str(executables['cu']),'-c',str(trial/'cu.yaml')],str(old),768)
 wait_ready('cu',lambda:sctp_port(38472),5)
 ue=executables['ue'];lp=str(ue.parent)+':'+str(out/'ue-runtime/usr/local/lib')+':'+str(old)
 launch('ue',[str(ue),'-O',str(out/'ue-synthetic.PRIVATE.conf'),'--uecap_file',str(out/'uecap_ports1.xml'),'-r','51','--numerology','1','--band','78','-C','3489420000','--ssb','0','-E','--thread-pool','-1','--device.name','oai_zmqdevif','--zmq.[0].tx_channels','tcp://127.0.0.1:2001','--zmq.[0].rx_channels','tcp://127.0.0.1:2000'],lp,1024)
 wait_ready('ue',lambda:any('RX socket for antenna 0 connected' in x for x in logs['ue']),12)
 launch('du',[str(executables['du']),'-c',str(trial/'du.yaml')],str(old),1536)
 # Use real F1 successful outcome as a readiness gate before starting a UE.
 wait_ready('du',lambda:any(x.get('f1ap.successfulOutcome_element') for x in decoder),5)
 deadline=time.monotonic()+22
 while time.monotonic()<deadline:
  drain()
  if any(x.get('pfcp.msg_type')=='51' and x.get('pfcp.cause')=='1' for x in decoder):
   interfaces=json.loads(subprocess.check_output(['ip','-j','address','show'],timeout=2))
   (trial/('interfaces-phase-'+str(round_number)+'.json')).write_text(json.dumps(interfaces))
   allocations={v for row in decoder for v in row.get('pfcp.ue_ip_addr_ipv4','').split(',') if v}
   try:ue_interface,ue_address=current_ue_interface(interfaces,allocations)
   except ValueError:continue
   ueifs=[x for x in interfaces if x['ifname']==ue_interface]
   if ueifs:
    if len(ueifs)!=1:raise RuntimeError('AMBIGUOUS_UE_USER_PLANE_INTERFACE')
    (trial/'user-plane-interfaces.json').write_text(json.dumps({'expected_ue_address':ue_address,'pfcp_allocations':sorted(allocations),'parent':interfaces,'upf_namespace':(trial/'upf-namespace.READY').read_text()},indent=2))
    for name,args in [('ping_up',['ping','-n','-c','3','-i','0.2','-W','2','-I',ueifs[0]['ifname'],'10.45.0.1']),('ping_down',['nsenter','-t',str(procs['upf'].pid),'-n','ping','-n','-c','3','-i','0.2','-W','2','-I','ogstun',ue_address])]:
     launch(name,args,'',128)
     until=time.monotonic()+8
     while procs[name].poll() is None and time.monotonic()<until:drain()
     if procs[name].poll()!=0:raise RuntimeError(name.upper()+'_FAILED')
    if round_number==0:
     evidence_deadline=time.monotonic()+2
     while time.monotonic()<evidence_deadline:
      drain(.05)
      ng=any(x.get('ngap.procedureCode')=='21' and x.get('ngap.successfulOutcome_element') for x in decoder)
      f1=any(x.get('f1ap.procedureCode')=='1' and x.get('f1ap.successfulOutcome_element') for x in decoder)
      reg=any('PROTOCOL_EVENT: Registration complete' in x for x in logs['amf'])
      pdu=any('PROTOCOL_EVENT: PDU session establishment accept' in x for x in logs['ue'])
      echoes=all(sum(x.get('icmp.type')==typ and x.get('gtp.message')=='0xff' for x in decoder)>=6 for typ in ('0','8'))
      if ng and f1 and reg and pdu and echoes:break
     else:raise RuntimeError('INITIAL_PROTOCOL_EVIDENCE_INCOMPLETE_NO_FAULT')
     first_phase={'decoded_protocol_metadata':decoder.copy(),'logs':{k:v.copy() for k,v in logs.items()},'process_exits':{k:p.poll() for k,p in procs.items()}}
     before_binding, _, _, _ = collect_owner_binding(decoder)
     window_processes = ('upf','smf','amf','cu','du','ue','n6-endpoint',
                         'n3-capture','n4-capture','n6-upf-capture','n6-dn-capture')
     def window_pins():
      pins = {}
      for name in window_processes:
       proc = procs[name]
       if proc.poll() is not None:
        raise RuntimeError('WINDOW_PROCESS_EXITED:'+name)
       root = pathlib.Path('/proc')/str(proc.pid)
       start_ticks = (root/'stat').read_text().rsplit(')',1)[1].split()[19]
       pins[name] = [proc.pid, start_ticks, os.readlink(root/'ns/net')]
      return pins
     before_pins = window_pins()
     network_command(['ip','route','add','192.0.2.2/32','dev',ue_interface,'src',ue_address])
     if before_pins['upf'][2] != upf_ns or upf_ns == host_netns:
      raise RuntimeError('FORWARD_HOOK_NAMESPACE_CHANGED')
     nft = upf_enter+['nft']
     table = 'native_probe_'+experiment[:12]
     network_command(nft+['add','table','inet',table])
     try:
      network_command(nft+['add','chain','inet',table,'probe',
                            '{ type filter hook forward priority 0; policy accept; }'])
      network_command(nft+['add','rule','inet',table,'probe',
                            'iifname','ogstun','oifname','l3-n6',
                            'ip','saddr',ue_address,'ip','daddr','192.0.2.2',
                            'icmp','type','echo-request','counter'])
      def hook_rule():
       rows = json.loads(subprocess.check_output(nft+['-a','-j','list','chain',
                                     'inet',table,'probe'],timeout=2))['nftables']
       return [row['rule'] for row in rows if 'rule' in row]
      [owned_rule] = hook_rule()
      # The baseline qualifies an exact-handle rollback before its traffic
      # phase. There is no drop action or loss-event authority in this mode.
      if (owned_rule.get('family'), owned_rule.get('table'), owned_rule.get('chain')) != ('inet', table, 'probe'):
       raise RuntimeError('NATIVE_N6_RULE_OWNERSHIP_UNVERIFIED')
      handle = owned_rule.get('handle')
      if type(handle) is not int or handle <= 0:
       raise RuntimeError('NATIVE_N6_RULE_HANDLE_UNVERIFIED')
      start_live_phase('a')
      window_started_at = time.time()
      for name,args in [
          ('n6-ue-probe',['ping','-n','-c','2','-i','0.2','-W','1','-I',ue_address,'192.0.2.2']),
          ('n6-dn-probe',dn_enter+['ping','-n','-c','2','-i','0.2','-W','1','-I','192.0.2.2',ue_address])]:
       proc=launch(name,args,'',128)
       until=time.monotonic()+4
       while proc.poll() is None and time.monotonic()<until:
        drain()
       if proc.poll()!=0:
        raise RuntimeError(name.upper()+'_FAILED')
      window_ended_at = time.time()
      [observed_rule] = hook_rule()
      [counter] = [part['counter'] for part in observed_rule['expr'] if 'counter' in part]
      if (observed_rule['handle'] != handle or counter['packets'] != 2
          or before_pins['upf'] != window_pins()['upf']):
       raise RuntimeError('NATIVE_N6_FORWARD_HOOK_COUNT_MISMATCH')
      network_command(nft+['delete','rule','inet',table,'probe','handle',str(handle)])
      if hook_rule():
       raise RuntimeError('NATIVE_N6_RULE_REMOVAL_UNVERIFIED')
     finally:
      network_command(nft+['delete','table','inet',table])
     # Start B while A is still running. Stop A only after B is verified
     # active, then send another real probe set through B alone. These are
     # separately closed, single-file captures, never dumpcap ring files.
     start_live_phase('b')
     run_overlap_probes('both',ue_address)
     close_live_phase('a')
     run_overlap_probes('b',ue_address)
     overlap_flush_until=time.monotonic()+1.2
     while time.monotonic()<overlap_flush_until:drain(.05)
     close_live_phase('b')
     first_phase['overlap_capture_health'] = {name:record['health']
                                              for name,record in live_records.items()}
     window_ended_at = time.time()
     after_binding, _, _, _ = collect_owner_binding(decoder)
     if before_binding != after_binding or before_pins != window_pins():
      raise RuntimeError('PROBE_WINDOW_OWNER_CHANGED')
     first_phase['owner_binding_verified'] = True
     first_phase['probe_window'] = {
      'scope':after_binding.scope, 'session_generation':after_binding.smf.context_generation,
      'pdu_session':after_binding.smf.psi, 'smf_seid':after_binding.smf.smf_seid,
      'upf_seid':after_binding.smf.upf_seid, 'ue_ip':after_binding.smf.address,
      'observed_at':time.time(), 'owners':before_pins,
     }
     capture_flush_until=time.monotonic()+2
     while time.monotonic()<capture_flush_until:drain(.05)
     captures = {}
     capture_status = {}
     for filename, display_filter in CAPTURES.items():
      name = 'n4-capture' if filename == 'native-n4.pcapng' else pathlib.Path(filename).stem
      process = procs[name]
      if process.poll() is not None:
       raise RuntimeError('CAPTURE_ENDED_BEFORE_WINDOW_FINALIZATION:'+name)
      os.killpg(process.pid,signal.SIGTERM)
      exit_code = process.wait(timeout=2)
      capture_status[name] = capture_health(trial/filename,exit_code)
      captures[pathlib.Path(filename).stem] = decode_capture(trial/filename,display_filter)
     packets = correlate_echoes(captures,ue_ip=ue_address,endpoint_ip='192.0.2.2',
                                 ran_n3='10.77.0.1',upf_n3='10.77.0.2')
     if any(not window_started_at <= float(stamp) <= window_ended_at
            for packet in packets for stamp in packet['timestamps'].values()):
      raise RuntimeError('CAPTURE_PACKET_OUTSIDE_LIVE_WINDOW')
     current_teids = {}
     for direction, source in (('uplink','10.77.0.1'),('downlink','10.77.0.2')):
      [current_teids[direction]] = {packet['teid'] for packet in packets
                                   if packet['outer'][0] == source}
     native_overlap = verify_overlap(
      live_records,
      owner=(before_binding.scope, before_binding.smf.context_generation,
             before_binding.smf.psi, before_binding.smf.smf_seid,
             before_binding.smf.upf_seid, ue_address),
      ue_ip=ue_address, endpoint_ip='192.0.2.2',
      ran_n3='10.77.0.1', upf_n3='10.77.0.2',teids=current_teids)
     packet_decisions = {}
     for direction, outer, taps in (
         ('uplink', ('10.77.0.1','10.77.0.2'), ('n3-capture','n6-upf-capture','n6-dn-capture')),
         ('downlink', ('10.77.0.2','10.77.0.1'), ('n6-dn-capture','n6-upf-capture','n3-capture'))):
      directional_packets = [packet for packet in packets if packet['outer'] == outer]
      [teid] = {packet['teid'] for packet in directional_packets}
      owner = (before_binding.scope, before_binding.smf.context_generation,
               before_binding.smf.psi, before_binding.smf.smf_seid, before_binding.smf.upf_seid,
               ue_address, *outer, teid)
      ledger = ProbeLedger(taps, owner, Decimal('1'))
      for tap in taps:
       observations = tuple((tuple(packet['inner']), Decimal(packet['timestamps'][tap]))
                            for packet in directional_packets)
       ledger.add(Segment(tap, owner, Decimal(str(window_started_at)),
                          Decimal(str(window_ended_at)), observations, True))
      packet_decisions[direction] = [ledger.evaluate(tuple(packet['inner']), controls_healthy=True)
                                     for packet in directional_packets]
      if not all(state == 'DELIVERED' for state in packet_decisions[direction]):
       raise RuntimeError('NATIVE_PACKET_LEDGER_INCONCLUSIVE:'+direction)
     closing_binding, closing_samples, closing_endpoints, _ = collect_owner_binding(decoder)
     if closing_binding != before_binding:
      raise RuntimeError('SESSION_CHANGED_DURING_LIVE_EVALUATION')
     _, closing_nas = owner_nas_sample[(closing_binding.ue, 0, subscriber_tag)]
     [closing_smf] = [sample for sample in closing_samples if sample.context == closing_binding.smf]
     with UeObserver(closing_binding.ue, host_netns=host_netns) as observer:
      observer.session = closing_binding.session
      current_path = observer.observe_owned_path()
     forwarding = ForwardingWindow(
      closing_binding.scope, closing_binding.session, window_started_at, window_ended_at,
      native_overlap['directions']['uplink']['delivered'],
      native_overlap['directions']['downlink']['delivered'], True)
     first_phase['probe_window']['path_corroboration'] = project_connected_path(
      closing_binding, current_path, closing_samples, forwarding,
      current_endpoints=closing_endpoints, now=time.time())

     first_phase['probe_window']['current_owner_sources'] = {
      'ue_nas_observed_at':closing_nas.observed_at,
      'ue_nas_state':closing_nas.state,
      'smf_state_observed_at':closing_smf.observed_at,
      'smf_state':closing_smf.state,
      'pfcp_establishment_at':closing_binding.session.response_at,
     }
     first_phase['probe_window']['live_evaluation'] = {
      'decision':'HEALTHY', 'start':window_started_at, 'end':window_ended_at,
      'evaluated_at':time.time(), 'capture_health':capture_status,
      'packet_decisions':packet_decisions,
      'native_overlap':native_overlap,
      'forward_hook':{'family':'inet','table':table,'chain':'probe','handle':handle,
                      'packets':counter['packets'],'removed':True},
     }
     if os.environ.get('L3_NATIVE_NAS_QUALIFICATION') == '1':
      channel, _ = owner_nas_sample[(closing_binding.ue, 0, subscriber_tag)]
      started_at = time.time()
      deadline = time.monotonic()+15
      reports = []
      while time.monotonic()<deadline:
       sample = channel.receive()
       if sample is not None and sample.observed_at >= started_at:
        if sample.state != 'REGISTERED':
         raise RuntimeError('PERIODIC_NAS_STATE_NOT_REGISTERED')
        if reports and not 0 < sample.observed_at-reports[-1]['observed_at'] <= 3:
         raise RuntimeError('PERIODIC_NAS_SAMPLE_GAP')
        reports.append({'observed_at':sample.observed_at,'sequence':channel.sequence,
                        'state':sample.state,'pid':sample.pid,'start_ticks':sample.start_ticks,
                        'namespace':sample.netns})
        if len(reports)>=6 and sample.observed_at-reports[0]['observed_at']>=9:
         break
       drain(.05)
      if len(reports)<6 or reports[-1]['observed_at']-reports[0]['observed_at']<9:
       raise RuntimeError('PERIODIC_NAS_CONTINUITY_UNVERIFIED')
      first_phase['probe_window']['periodic_nas'] = reports
      # Extend this opt-in receipt past the initial PFCP admission horizon.
      # The flat decoder and its peer stay live and are not reused after exit.
      if procs['decoder'].poll() is not None or capture_pin(procs['upf']) != tuple(before_pins['upf']):
       raise RuntimeError('RETAINED_OWNER_OBSERVER_GENERATION_CHANGED')
      continued, current_samples, _, _ = collect_owner_binding(
       decoder, anchor=closing_binding, checked_since=started_at)
      if capture_pin(procs['upf']) != tuple(before_pins['upf']):
       raise RuntimeError('RETAINED_UPF_GENERATION_CHANGED')
      observed_at = time.time()
      if observed_at-continued.session.response_at <= 20:
       raise RuntimeError('RETAINED_QUALIFICATION_BEFORE_PFCP_HORIZON')
      first_phase['probe_window']['retained_owner'] = {
       'pdu_session': continued.smf.psi, 'smf_seid': continued.smf.smf_seid,
       'upf_seid': continued.smf.upf_seid, 'pdu_generation': continued.smf.context_generation,
       'initial_pfcp_at': continued.session.response_at, 'checked_at': observed_at,
       'smf_observed_at': current_samples[-1].observed_at,
       'upf_generation': list(capture_pin(procs['upf'])),
       'installed_rules': 'UNKNOWN', 'n4_peer_recovery_state': 'UNKNOWN',
      }
     if short_impairment:
      from scripts.layer3.native_overlap_evidence import _observations
      short = {'decision':'UNKNOWN','pdu':closing_binding.smf.psi,
               'smf_seid':closing_binding.smf.smf_seid,'upf_seid':closing_binding.smf.upf_seid}
      first_phase['short_upf_impairment'] = short
      selected_id = 10000 + int(experiment[:4],16)%50000
      short['icmp_identifier'] = selected_id
      owned_upf = tuple(before_pins['upf'])
      started = time.time()
      def verify_short_owner(since):
       if (capture_pin(procs['upf']) != owned_upf or owned_upf[2] != upf_ns
           or owned_upf[2] == host_netns or procs['decoder'].poll() is not None):
        raise RuntimeError('SHORT_IMPAIRMENT_OWNER_UNVERIFIED')
       ret, samples, _, _ = collect_owner_binding(decoder,anchor=closing_binding,checked_since=since)
       if capture_pin(procs['upf']) != owned_upf:
        raise RuntimeError('SHORT_IMPAIRMENT_UPF_REPLACED')
       return {'checked_at':time.time(),'smf_at':samples[-1].observed_at,'generation':ret.smf.context_generation}
      def probe_selected(tag, expected):
       cmd=['ping','-n','-c','2','-i','0.2','-W','.7','-e',str(selected_id),'-I',ue_address,'192.0.2.2']
       if launch(tag,cmd,'',128).wait(timeout=3) != expected:
        raise RuntimeError('UNEXPECTED_SELECTED_PROBE_RESULT:'+tag)
      table = 'native_short_'+experiment[:12]
      short['rule'] = {'table':table,'chain':'probe','upf_owner':owned_upf}
      network_command(nft+['add','table','inet',table])
      try:
       network_command(nft+['add','chain','inet',table,'probe',
                            '{ type filter hook forward priority 0; policy accept; }'])
       selector = ['iifname','ogstun','oifname','l3-n6','ip','saddr',ue_address,
                   'ip','daddr','192.0.2.2','icmp','type','echo-request','icmp','id',str(selected_id)]
       network_command(nft+['add','rule','inet',table,'probe',*selector,'counter'])
       [selector_rule] = hook_rule()
       probe_selected('short-selector-probe',0)
       [counted] = hook_rule()
       if counted['handle'] != selector_rule['handle'] or [
          x['counter']['packets'] for x in counted['expr'] if 'counter' in x] != [2]:
        raise RuntimeError('SHORT_IMPAIRMENT_SELECTOR_NOT_QUALIFIED')
       network_command(nft+['delete','rule','inet',table,'probe','handle',str(counted['handle'])])
       if hook_rule():
        raise RuntimeError('SHORT_IMPAIRMENT_COUNTER_ROLLBACK_UNVERIFIED')
       network_command(nft+['add','set','inet',table,'armed','{ type ipv4_addr; flags timeout; }'])
       network_command(nft+['add','rule','inet',table,'probe',*selector,'ip','saddr','@armed','counter','drop'])
       [drop] = hook_rule()
       handle = drop['handle']
       short['rule'].update(handle=handle, max_armed_seconds=6, selector_matches=2)
       if full_upf_lifecycle:
        import tempfile
        from scripts.layer3.native_upf_lifecycle import assess_timing, evaluate_epoch
        from scripts.layer3.private_upf_admission import UpfAdmission
        full={'decision':'UNKNOWN','session':short['pdu'],'smf_seid':short['smf_seid'],
              'upf_seid':short['upf_seid'],'owner':owned_upf,'windows':[],
              'rule':{'table':table,'chain':'probe','handle':handle,'icmp_id':selected_id,'expiry_seconds':85}}
        first_phase['full_upf_lifecycle']=full
        with tempfile.TemporaryDirectory(prefix='upf-admission-',dir=trial) as directory:
         admission = UpfAdmission(pathlib.Path(directory)/'journal',experiment,short['pdu'])
         phases=iter(NATIVE_ALARM_PHASES)
         phase=next(phases)
         start_live_phase(phase)
         last_owner=verify_short_owner(started)
         full['armed_at']=time.time()
         network_command(nft+['add','element','inet',table,'armed','{',ue_address,'timeout','85s','}'])
         degraded=True
         quarters=0
         losses=0
         while True:
          if (time.monotonic()-start > coverage_seconds-7 or
              degraded and time.time()-full['armed_at'] > 79):
           raise RuntimeError('UPF_FULL_CAPTURE_OR_RULE_DEADLINE')
          probe_selected('lifecycle-selected-'+phase,1 if degraded else 0)
          control=dn_enter+['ping','-n','-c','2','-i','0.2','-W','1','-I','192.0.2.2',ue_address]
          if launch('lifecycle-control-'+phase,control,'',128).wait(timeout=3)!=0:
           raise RuntimeError('UPF_LIFECYCLE_REVERSE_CONTROL_FAILED')
          if degraded:
           losses+=2
           [current_rule]=hook_rule()
           if current_rule['handle']!=handle or [
               part['counter']['packets'] for part in current_rule['expr'] if 'counter' in part]!=[losses]:
            raise RuntimeError('UPF_LIFECYCLE_DROP_COUNTER_MISMATCH')
          successor=next(phases, None)
          if successor is None:
           raise RuntimeError("UPF_LIFECYCLE_CAPTURE_PHASES_EXHAUSTED")
          start_live_phase(successor)
          close_live_phase(phase)
          records={tap:live_records[f'native-{tap}-window-{phase}'] for tap in NATIVE_ROLLING_TAPS}
          if max(live_records[f'native-{tap}-window-{successor}']['start'] for tap in NATIVE_ROLLING_TAPS)>=min(
             record['end'] for record in records.values()):
           raise RuntimeError('UPF_LIFECYCLE_CAPTURE_GAP')
          packet_evidence=evaluate_epoch(records,(experiment,short['pdu'],short['smf_seid'],short['upf_seid']),
                                         ue_address,current_teids,selected_id,degraded=degraded)
          last_owner=verify_short_owner(last_owner['checked_at'])
          observed_at=min(record['end'] for record in records.values())
          received=admission.submit('FORWARDING_LOSS_VERIFIED' if degraded else 'FORWARDING_RESTORED_VERIFIED',observed_at)
          full['windows'].append({'phase':phase,'degraded':degraded,'observed_at':observed_at,'owner':last_owner,
            'captures':{tap:{k:r[k] for k in ('start','end','health')} for tap,r in records.items()},
            'packet_evidence':packet_evidence,'admission':received})
          if len(full['windows'])>=2 and observed_at-full['windows'][-2]['observed_at']>6:
           raise RuntimeError('UPF_LIFECYCLE_MEASURED_CADENCE_EXCEEDED')
          phase=successor
          if degraded:
           quarters+=1
           if quarters==3:
            full['max_qualification_gap']=assess_timing(full['windows'],maximum_gap=6)
            if time.monotonic()-start+120 > coverage_seconds-7:
             raise RuntimeError('UPF_LIFECYCLE_INSUFFICIENT_REMAINING_BUDGET')
           if received['incidents']:
            if quarters<3 or received['alarm_status']!='firing' or not any(
                action['action']=='observe_notify' and action['execution_status']=='DISABLED' for action in received['actions']):
             raise RuntimeError('UPF_LIFECYCLE_FIRING_ADMISSION_UNVERIFIED')
            full.setdefault('first_firing_admission',received)
            # The engine uses receipt time for firing eligibility. Keep the rule
            # installed until independent capture timestamps also span 60 seconds.
            if observed_at-received['condition_since']<60:
             continue
            full['firing']=received
            network_command(nft+['delete','rule','inet',table,'probe','handle',str(handle)])
            if hook_rule():
             raise RuntimeError('UPF_LIFECYCLE_RULE_REMOVAL_UNVERIFIED')
            full['removed_at']=time.time()
            degraded=False
          elif received['alarm_state']=='CLEARED':
           if (observed_at-received['condition_since']<60
               or received['alarm_id']!=full['firing']['alarm_id']
               or received['correlation_id']!=full['firing']['correlation_id']
               or {item['incident_id'] for item in received['incidents'] if item['state']=='RESOLVED'}
                   !={item['incident_id'] for item in full['firing']['incidents']}):
            raise RuntimeError('UPF_LIFECYCLE_CLEARANCE_UNVERIFIED')
           full['cleared']=received
           # This successor was opened only to establish overlap with the
           # final verified window. It has no probe epoch to evaluate.
           close_live_phase(phase,evaluate=False)
           full['unused_successor_stopped']=phase
           full['decision']='FIRING_RESTORED_CLEARED_RESOLVED'
           break
        reason='BASELINE_CHECKPOINT_COMPLETE';break

       start_live_phase('r00')
       short['owner_before'] = verify_short_owner(started)
       short['armed_at'] = time.time()
       network_command(nft+['add','element','inet',table,'armed','{',ue_address,'timeout','6s','}'])
       try:
        probe_selected('short-impaired-probe',1)
        control = dn_enter+['ping','-n','-c','2','-i','0.2','-W','1','-I','192.0.2.2',ue_address]
        if launch('short-control-probe',control,'',128).wait(timeout=3)!=0:
         raise RuntimeError('SHORT_IMPAIRMENT_REVERSE_CONTROL_FAILED')
        [drop] = hook_rule()
        if drop['handle']!=handle or [x['counter']['packets'] for x in drop['expr'] if 'counter' in x]!=[2]:
         raise RuntimeError('SHORT_IMPAIRMENT_RULE_COUNT_MISMATCH')
        short['rule']['drops']=2
       finally:
        network_command(nft+['delete','rule','inet',table,'probe','handle',str(handle)])
        if hook_rule():
         raise RuntimeError('SHORT_IMPAIRMENT_DROP_ROLLBACK_UNVERIFIED')
        short['rule']['removed_at']=time.time()
      finally:
       network_command(nft+['delete','table','inet',table])
      flush_until=time.monotonic()+1.2
      while time.monotonic()<flush_until:drain(.05)
      close_live_phase('r00')
      ledger = ProbeLedger(NATIVE_ROLLING_TAPS,(closing_binding.scope,short['pdu'],short['smf_seid'],short['upf_seid']),Decimal('1'))
      short['captures'] = {}
      control_keys = []
      for tap in NATIVE_ROLLING_TAPS:
       record=live_records[f'native-{tap}-window-r00']
       observed=_observations(record['rows'],tap,ue_ip=ue_address,endpoint_ip='192.0.2.2',
                              ran_n3='10.77.0.1',upf_n3='10.77.0.2',teids=current_teids)
       selected=tuple((key,at) for key,at in observed
                      if key[0]==ue_address and key[2]=='8' and int(key[3],0)==selected_id)
       controls={key for key,_ in observed if int(key[3],0)!=selected_id}
       control_keys.append(controls)
       ledger.add(Segment(tap,ledger.owner,Decimal(str(record['start'])),
                          Decimal(str(record['end'])),selected,True))
       short['captures'][tap]={'health':record['health'],'selected':[(list(key),str(at)) for key,at in selected],
                               'controls':len(controls),'start':record['start'],'end':record['end']}
      if len(control_keys[0])!=4 or any(keys!=control_keys[0] for keys in control_keys):
       raise RuntimeError('SHORT_IMPAIRMENT_INDEPENDENT_CONTROL_UNKNOWN')
      if len(ledger.observations)!=2 or any(
          ledger.evaluate(key,controls_healthy=True)!='FORWARDING_LOSS_CANDIDATE' for key in ledger.observations):
       raise RuntimeError('SHORT_IMPAIRMENT_LOSS_ATTRIBUTION_UNKNOWN')
      short['owner_after_loss'] = verify_short_owner(short['owner_before']['checked_at'])
      if qualify_upf_admission:
       import tempfile
       from scripts.layer3.private_upf_admission import UpfAdmission
       admission_scope = tempfile.TemporaryDirectory(prefix='upf-admission-',dir=trial)
       admission = UpfAdmission(pathlib.Path(admission_scope.name)/'journal',experiment,short['pdu'])
       short['admission'] = [admission.submit('FORWARDING_LOSS_VERIFIED',short['owner_after_loss']['checked_at'])]
       if short['admission'][0]['incidents']:
        raise RuntimeError('UPF_ADMISSION_FIRED_BEFORE_PERSISTENCE')

      start_live_phase('r01')
      probe_selected('short-restored-probe',0)
      run_overlap_probes('short-restored',ue_address)
      flush_until=time.monotonic()+1.2
      while time.monotonic()<flush_until:drain(.05)
      close_live_phase('r01')
      restored={tap:live_records[f'native-{tap}-window-r01'] for tap in NATIVE_ROLLING_TAPS}
      recovered=correlate_echoes(
       {'n3-capture':restored['n3']['rows'],'n6-upf-capture':restored['n6-upf']['rows'],
        'n6-dn-capture':restored['n6-dn']['rows']},
       ue_ip=ue_address,endpoint_ip='192.0.2.2',ran_n3='10.77.0.1',upf_n3='10.77.0.2')
      if sum(int(row['inner'][3],0)==selected_id for row in recovered)!=4:
       raise RuntimeError('SHORT_IMPAIRMENT_SAME_SELECTOR_RECOVERY_UNKNOWN')
      for direction, source in (('uplink','10.77.0.1'),('downlink','10.77.0.2')):
       if {row['teid'] for row in recovered if row['outer'][0]==source}!={current_teids[direction]}:
        raise RuntimeError('SHORT_IMPAIRMENT_RECOVERY_TUNNEL_CHANGED')

      short['owner_restored'] = verify_short_owner(short['owner_after_loss']['checked_at'])
      if qualify_upf_admission:
       short['admission'].append(admission.submit('FORWARDING_RESTORED_VERIFIED',short['owner_restored']['checked_at']))
       if short['admission'][1]['incidents'] or short['admission'][1]['alarm_state']=='CLEARED':
        raise RuntimeError('UPF_ADMISSION_RECOVERY_BYPASSED_PERSISTENCE')
       admission_scope.cleanup()

      short['recovered_packets']=recovered
      short['recovery_capture_health']={tap:record['health'] for tap,record in restored.items()}
      short['decision']='CONTROLLED_FORWARDING_LOSS_AND_RESTORATION_VERIFIED'
     elif extended_profile:
      rolling = {
       'decision':'UNKNOWN','required_observation_seconds':120,'windows':[],
       'anchor':{'session_generation':closing_binding.smf.context_generation,
                 'pdu_session':closing_binding.smf.psi,'smf_seid':closing_binding.smf.smf_seid,
                 'upf_seid':closing_binding.smf.upf_seid,
                 'initial_pfcp_at':closing_binding.session.response_at,
                 'ue_ip':closing_binding.session.address},
      }
      first_phase['rolling_qualification'] = rolling
      owner_checked_at = time.time()
      rolling_started = time.monotonic()
      phases = iter(NATIVE_ROLLING_PHASES)
      phase = next(phases)
      start_live_phase(phase)
      run_overlap_probes(phase,ue_address)
      while True:
       successor = next(phases)
       start_live_phase(successor)
       run_overlap_probes(successor,ue_address)
       flush_until = time.monotonic()+1.2
       while time.monotonic()<flush_until:drain(.05)
       close_live_phase(phase)
       closed = {tap:live_records[f'native-{tap}-window-{phase}'] for tap in NATIVE_ROLLING_TAPS}
       coverage_end = min(item['end'] for item in closed.values())
       successor_start = max(live_records[f'native-{tap}-window-{successor}']['start']
                             for tap in NATIVE_ROLLING_TAPS)
       if successor_start >= coverage_end:
        raise RuntimeError('ROLLING_CAPTURE_COVERAGE_GAP')
       try:
        fresh_packets = correlate_echoes(
         {'n3-capture':closed['n3']['rows'],'n6-upf-capture':closed['n6-upf']['rows'],
          'n6-dn-capture':closed['n6-dn']['rows']},
         ue_ip=ue_address,endpoint_ip='192.0.2.2',ran_n3='10.77.0.1',upf_n3='10.77.0.2')
       except ValueError:
        rolling['incomplete_segment'] = {'phase':phase,'captures':closed}
        raise
       for direction, source in (('uplink','10.77.0.1'),('downlink','10.77.0.2')):
        matching = [packet for packet in fresh_packets if packet['outer'][0] == source]
        if len(matching)<2 or {packet['teid'] for packet in matching}!={current_teids[direction]}:
         raise RuntimeError('ROLLING_TUNNEL_CONTINUITY_UNKNOWN')
       if procs['decoder'].poll() is not None or capture_pin(procs['upf']) != tuple(before_pins['upf']):
        raise RuntimeError('ROLLING_OBSERVER_GENERATION_CHANGED')
       continued, current_samples, _, _ = collect_owner_binding(
        decoder,anchor=closing_binding,checked_since=owner_checked_at)
       checked= time.time()
       if checked-owner_checked_at>10 or capture_pin(procs['upf']) != tuple(before_pins['upf']):
        raise RuntimeError('ROLLING_OWNER_FRESHNESS_OR_GENERATION')
       _, nas = owner_nas_sample[(continued.ue,0,subscriber_tag)]
       rolling['windows'].append({
        'phase':phase,'checked_at':checked,'nas_at':nas.observed_at,
        'cu_at':current_samples[0].observed_at,'amf_at':current_samples[1].observed_at,
        'smf_at':current_samples[-1].observed_at,'successor_start':successor_start,
        'capture_end':coverage_end,'captures':{tap:{k:item[k] for k in ('start','end','health')}
                    for tap,item in closed.items()},'packets':fresh_packets,
       })
       owner_checked_at=checked
       phase=successor
       if time.monotonic()-rolling_started>=120:
        close_live_phase(phase)
        rolling['observation_seconds']=time.monotonic()-rolling_started
        rolling['decision']='HEALTHY_OWNER_AND_FORWARDING'
        break
       if time.monotonic()-start>=coverage_seconds-8:
        raise RuntimeError('EXTENDED_CAPTURE_BUDGET_EXHAUSTED')
     reason='BASELINE_CHECKPOINT_COMPLETE';break
  if any('PROTOCOL_EVENT: Registration reject' in x for x in logs.get('ue',[])):
   reason='REGISTRATION_REJECT_OBSERVED';break
  for name in ['mongo','nrf','udr','udm','ausf','pcf','nssf','bsf','upf','smf','amf','cu','du','ue']:
   if procs[name].poll() is not None:raise RuntimeError(name.upper()+'_EXITED')
 if reason is None:reason='RESTORATION_PHASE_DEADLINE_EXPIRED' if fault else 'INITIAL_PROTOCOL_DEADLINE_EXPIRED'
except Exception as e:reason=str(e)
finally:
 for name in [*(name for name in procs if name.startswith('native-') and '-window-r' in name),*NATIVE_OVERLAP_PROCESSES,'n6-ue-probe-both','n6-dn-probe-both',
              'n6-ue-probe-b','n6-dn-probe-b',
              'n3-capture','n4-capture','n6-upf-capture','n6-dn-capture','ue','du','cu','amf','smf','upf','bsf','nssf','pcf','ausf','udm','udr','nrf','n6-ue-probe','n6-dn-probe','n6-endpoint','decoder','seed','mongo']:
  if name not in procs:continue
  p=procs[name]
  if p.poll() is None:
   lifecycle.append({'operation':'SIGTERM','component':name,'monotonic':time.monotonic()});os.killpg(p.pid,signal.SIGTERM)
   until=time.monotonic()+(6 if name=='ue' else 1)
   while p.poll() is None and time.monotonic()<until:
    try:drain(.02)
    except Exception:break
 deadline=time.monotonic()+1
 while time.monotonic()<deadline:
  try:drain(.05)
  except Exception:break
 for name,p in procs.items():
  if p.poll() is None:os.killpg(p.pid,signal.SIGKILL)
  p.wait(timeout=2);lifecycle.append({'operation':'REAPED','component':name,'exit':p.returncode,'monotonic':time.monotonic()})
 for k,b in pending.items():
  if b:line(k[0],b.decode(errors='replace'))
 for pair in owner_sockets.values():
  for sock in pair:sock.close()
 r={'retirement_diagnostics':retirement.diagnostics() if retirement else {},'protocol_restored':protocol_restored,'replacement_admission':replacement,'loopback_counters':pathlib.Path('/proc/net/dev').read_text(),'cgroup':{k:(cg/k).read_text().strip() for k in ['memory.max','memory.peak','memory.events','cpu.max','pids.max']},'scope':'isolated cran lifecycle verification; no recovery mechanism; private synthetic database; UPF separate namespace; shared Core unreachable','reason':reason,'ssb_derivation':{'dl_arfcn':632628,'ssb_arfcn':632256,'center_hz':3489420000,'ssb_center_hz':3483840000,'grid_point_a_hz':3480240000,'ssb_start_subcarrier':0},'wall_seconds':time.monotonic()-start,'process_exits':{k:p.returncode for k,p in procs.items()},'logs':logs,'decoded_protocol_metadata':decoder,'collector_status':'COMPLETED' if reason=='BASELINE_CHECKPOINT_COMPLETE' else 'INCOMPLETE','lifecycle':lifecycle,'fault':fault,'first_phase':first_phase,'last_process_cpu':process_cpu}
 (trial/'result.json').write_text(json.dumps(r,indent=2));print(json.dumps({'reason':reason,'exits':r['process_exits'],'decoded_frames':len(decoder),'wall_seconds':r['wall_seconds']},indent=2))
