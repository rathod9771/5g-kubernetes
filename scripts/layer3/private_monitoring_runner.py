"""Disposable private AMF scrape trial, evolved from the verified short runner."""
import argparse,hashlib,json,os,pathlib,secrets,signal,subprocess,sys,threading,time,urllib.request
import yaml
from flask import Flask, request
from werkzeug.serving import make_server
from scripts.assurance.api import register
from scripts.assurance.model import timestamp
from scripts.assurance.private_target_alert import PrivateScrapeFailedAlert, PrivateTargetAlert, PrivateTargetRecovery
from scripts.layer3.native_sctp import Endpoint
from scripts.assurance.adapters import Prometheus
from scripts.layer3.isolated_radio_transport import require_isolation
from scripts.layer3.disposable_runtime import private_target_budget

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('binaries', type=pathlib.Path)
parser.add_argument('core_fixture', type=pathlib.Path)
parser.add_argument('rule', type=pathlib.Path)
parser.add_argument('evidence', type=pathlib.Path)
parser.add_argument('--zero-sample-fixture', action='store_true',
                    help='Use the disposable experimental HTTP exposition process')
parser.add_argument('--resources', type=pathlib.Path, help='Reviewed phase maxima for healthy resource-only qualification')
parser.add_argument('--alarm-evidence', type=pathlib.Path, help='Verified healthy resource hold evidence')
parser.add_argument('--probe', choices=('prometheus', 'alertmanager', 'receiver', 'transport',
                                        'unresponsive', 'runner', 'restoration', 'evidence', 'cleanup', 'timeout',
                                        'fixture-exit', 'fixture-response'))
args = parser.parse_args()
if args.alarm_evidence and not args.resources:
    parser.error('Alarm requires the same resource-qualified budget')
fixture = args.zero_sample_fixture
policy = 'PrometheusScrapeFailed' if fixture else 'PrometheusTargetDown'
job = 'disposable-exposition-fixture' if fixture else 'disposable-open5gs-amf'
service = 'disposable-exposition' if fixture else 'disposable-amf'
if args.probe in ('fixture-exit', 'fixture-response') and not fixture:
    parser.error('Fixture probes require --zero-sample-fixture')
if args.resources and args.probe:
    parser.error('Failure probes use the short profile')
os.umask(0o077)
root = pathlib.Path(os.environ['RUNTIME_DIRECTORY']).resolve(strict=True)
source = args.core_fixture.resolve(strict=True)
binaries = args.binaries.resolve(strict=True)
evidence = args.evidence.resolve(strict=True)
if root.stat().st_uid != os.getuid() or root.stat().st_mode & 0o077:
    raise SystemExit('Private storage requires an owner-only RuntimeDirectory')
boot = time.monotonic()
budget = private_target_budget(policy=policy, **json.loads(args.resources.read_text())) if args.resources else None
if args.alarm_evidence:
    qualification = json.loads(args.alarm_evidence.read_text())
    if (qualification.get('status') != 'HEALTHY_RESOURCE_HOLD_PASS' or qualification.get('budget') != budget
            or qualification.get('policy', 'PrometheusTargetDown') != policy):
        raise SystemExit('Missing matching resource qualification')
hard_deadline = boot + (budget['deadline_seconds'] if budget else 45)
phase_deadline = hard_deadline
phase_name = 'initial'
def phase(name, seconds):
    global phase_deadline, phase_name
    phase_name = name
    phase_deadline = min(hard_deadline, time.monotonic()+seconds)
require_isolation(os.environ['L3_HOST_NETNS'])
for family in ([],['-6']):
    if json.loads(subprocess.check_output(['ip','-j',*family,'route','show','default'])):
        raise ValueError('Default route in disposable namespace')
run='private-core-'+secrets.token_hex(5)
core=source/'core-runtime/opt/open5gs'
if not fixture:
    amf=yaml.safe_load((source/'cran-trial-21/amf.yaml').read_text())
    amf['amf']['metrics']={'server':[{'address':'127.0.0.5','port':9090}]}
rulefile=args.rule
rules=yaml.safe_load(rulefile.read_text())
rule,=[r for g in rules['spec']['groups'] for r in g['rules'] if r.get('alert')==policy]
expression = '(scrape_samples_scraped == 0) and on (job,instance) (up == 1)' if fixture else 'up == 0'
if (rule['expr'],rule['for'],rule['keep_firing_for']) != (expression,'5m','2m'):
    raise ValueError('Unexpected rule condition or timing')
def config(name, data):
    path=root/name
    path.write_text(yaml.safe_dump(data))
    return path
amfc=None if fixture else config('amf.yaml',amf)
config('rules.yaml',{'groups':[{'name':'existing-private-rule' if fixture else 'existing-target-down','rules':[rule]}]})
prom=config('prometheus.yaml',{'global':{'scrape_interval':'1s','evaluation_interval':'1s','scrape_timeout':'500ms','external_labels':{'cluster':run}},
    'rule_files':[str(root/'rules.yaml')],
    'alerting':{'alertmanagers':[{'static_configs':[{'targets':['127.0.0.1:19093']}]}]},
    'scrape_configs':[{'job_name':job,'static_configs':[{'targets':['127.0.0.5:9090'],
                       'labels':{'namespace':run,'service':service}}]}]})
token=secrets.token_urlsafe(48)
token_file=root/'webhook.token'
token_file.write_text(token)
os.environ['L3_WEBHOOK_TOKEN']=token
ac=config('alertmanager.yaml',{'route':{'receiver':'native-layer3','group_wait':'1s','group_interval':'1s'},
 'receivers':[{'name':'native-layer3','webhook_configs':[{'url':'http://127.0.0.1:19095/api/assurance/webhook',
 'send_resolved':True,'http_config':{'authorization':{'credentials_file':str(token_file)}}}]}]})
(root/'receiver').mkdir()
app=Flask('private-layer3')
delivery_rejections = []
delivery_acceptances = []
@app.after_request
def record_delivery(response):
    if request.path == '/api/assurance/webhook' and response.status_code >= 400:
        detail = response.get_json(silent=True) or {}
        delivery_rejections.append({'at': time.time(), 'status': response.status_code,
                                    'reason': str(detail.get('error', 'Unknown rejection'))[:160],
                                    'diagnostics': detail.get('diagnostics', {})})
        del delivery_rejections[:-20]
    if request.path == '/api/assurance/webhook' and response.status_code == 200:
        payload = request.get_json(silent=True) or {}
        alerts = payload.get('alerts', [])
        state = alerts[0].get('status') if len(alerts) == 1 else None
        if state in ('firing', 'resolved'):
            notification = alerts[0]
            end = notification.get('endsAt')
            delivery_acceptances.append({'status':state,'at':time.time(),
                                         'fingerprint':notification['fingerprint'],
                                         'starts_at':timestamp(notification['startsAt']),
                                         'ends_at':None if end=='0001-01-01T00:00:00Z' else timestamp(end)})
            del delivery_acceptances[:-20]
    return response

pins=[]
labels={**rule['labels'],'alertname':policy,'cluster':run,'namespace':run,
        'job':job,'instance':'127.0.0.5:9090','service':service}
def check_generation():
    return len(pins)==2 and all(Endpoint.pin(p.pid,p.executable,host_netns=os.environ['L3_HOST_NETNS'])==p for p in pins)
gate_args=(labels,Prometheus('http://127.0.0.1:19090',max_age=4),
                               lambda:get('19090/api/v1/alerts')['data']['alerts'],check_generation)
target_pin=None
def target_generation():
    if target_pin is None:
        return None
    try:
        return Endpoint.pin(target_pin.pid,target_pin.executable,host_netns=os.environ['L3_HOST_NETNS'])
    except (OSError,ValueError):
        return None
private_gate=(PrivateScrapeFailedAlert(*gate_args, target_generation) if fixture
              else PrivateTargetAlert(*gate_args))
recovery_observer=PrivateTargetRecovery(private_gate,target_generation)
recovery_poll=register(app, lambda:{'RUNTIME_DIR':str(root/'receiver')},private_target_alert=private_gate,
                       private_recovery=recovery_observer)
server=make_server('127.0.0.1',19095,app)
thread=threading.Thread(target=server.serve_forever, daemon=True)
thread.start()
procs=[]
services={}
required=set()
def launch(label, argv, env=None):
    with (root/(label+'.log')).open('ab') as stream:
        p=subprocess.Popen(list(map(str,argv)),env=env,stdout=stream,stderr=stream)
    procs.append(p)
    services[label]=p
    return p
def wait(probe, timeout=7):
    until=min(phase_deadline, time.monotonic()+timeout)
    while time.monotonic()<until:
        supervise()
        try:
            value=probe()
            if value:
                return value
        except (OSError,ValueError,KeyError):
            pass
        time.sleep(.8 if args.alarm_evidence else .2)
    raise RuntimeError('Deadline or failed probe: '+phase_name)
def get(addr):
    with urllib.request.urlopen('http://127.0.0.1:'+addr,timeout=.8) as reply:
        return json.load(reply)
def supervise():
    if not thread.is_alive():
        raise RuntimeError('Receiver stopped')
    for name in sorted(required):
        if services[name].poll() is not None:
            raise RuntimeError('Monitoring process stopped: '+name)
    if time.monotonic() >= phase_deadline:
        raise RuntimeError('Phase deadline: '+phase_name)

def fixture_mode(mode):
    pending=root/'exposition-mode.tmp'
    pending.write_text(mode)
    pending.replace(root/'exposition-mode')

def fixture_response(expect_empty):
    with urllib.request.urlopen('http://127.0.0.5:9090/metrics',timeout=.8) as reply:
        size=len(reply.read(1024))
        if reply.status!=200 or (size==0)!=expect_empty or target_generation()!=target_pin:
            raise RuntimeError('Fixture response or generation mismatch')
        return {'status':reply.status,'body_bytes':size,'at':time.time()}

def target_start():
    if fixture:
        fixture_mode('healthy')
        env={key:os.environ[key] for key in ('PATH','PYTHONPATH','L3_HOST_NETNS','RUNTIME_DIRECTORY')}
        return launch('fixture',[sys.executable,'-B','-m','scripts.layer3.private_exposition_fixture'],env)
    return amf_start()

target_executable=pathlib.Path(sys.executable) if fixture else core/'bin/open5gs-amfd'

def interrupt_target(process):
    if fixture:
        fixture_mode('empty')
    else:
        stop(process)

def restore_target():
    if fixture:
        fixture_mode('healthy')
        return services['fixture']
    return amf_start()

def amf_start():
    env=dict(os.environ,LD_LIBRARY_PATH=str(core/'lib/x86_64-linux-gnu')+':'+str(source/'core-needed-libs'))
    return launch('amf',[core/'bin/open5gs-amfd','-c',amfc],env)
def stop(process):
    if process.poll() is None:
        process.terminate()
        try:process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=2)
def scrape(expected):
    out=adapter.latest_joint_scrape_sample() if fixture else adapter.measurement('up','up')
    if out['provenance']!='LIVE' or len(out['value'])!=1:
        return
    sample=out['value'][0]
    if fixture:
        count=sample['sample_count']
        if sample['labels'].get('service')!=service or sample['value']!=1 or (count>0)!=bool(expected):
            return
    if (sample['value'],sample['labels'].get('job'),sample['labels'].get('instance'),sample['labels'].get('namespace'))==(
            (1 if fixture else expected),job,'127.0.0.5:9090',run) and 0<=time.time()-sample['at']<=4:
        return sample
result={'identity':run,'policy':policy,'experimental_http_fixture':fixture,'namespace':os.readlink('/proc/self/ns/net'),'budget':budget,'probe':args.probe,
        'delivery_rejections':delivery_rejections, 'delivery_acceptances':delivery_acceptances,
        'runtime_modules':{}}
for name in ('scripts.assurance.api','scripts.assurance.private_target_alert'):
    module=pathlib.Path(sys.modules[name].__file__).resolve()
    result['runtime_modules'][name]={'path':str(module),'sha256':hashlib.sha256(module.read_bytes()).hexdigest()}
(evidence/'ownership.json').write_text(json.dumps({'namespace':result['namespace'],'pid':os.getpid()}))
def checkpoint(name):
    path=evidence/(name+'.json')
    temporary=path.with_suffix('.tmp')
    temporary.write_text(json.dumps(result,indent=2))
    temporary.replace(path)

try:
    subprocess.run([binaries/'promtool','check','config',prom],check=True,timeout=5)
    amf_process=target_start()
    if fixture:required.add('fixture')
    launch('alertmanager',[binaries/'alertmanager','--config.file='+str(ac),'--storage.path='+str(root/'alert-data'),
                          '--web.listen-address=127.0.0.1:19093','--cluster.listen-address='])
    launch('prometheus',[binaries/'prometheus','--config.file='+str(prom),'--storage.tsdb.path='+str(root/'prom-data'),
                        '--web.listen-address=127.0.0.1:19090','--storage.tsdb.retention.size=64MB'])
    required.update(('alertmanager','prometheus'))
    phase('healthy',budget['phases']['healthy'] if budget else 15)
    for proc,binary in zip(procs[1:],('alertmanager','prometheus')):
        pins.append(wait(lambda:Endpoint.pin(proc.pid,binaries/binary,host_netns=os.environ['L3_HOST_NETNS'])))
    try:
        urllib.request.urlopen(urllib.request.Request('http://127.0.0.1:19095/api/assurance/webhook',
                   data=b'{"alerts":[]}',headers={'Content-Type':'application/json','Authorization':'Bearer '+token}),timeout=1)
    except urllib.error.HTTPError as error:
        assert error.code==400 and b'Private receiver requires exactly one alert' in error.read()
        result['authenticated_non_alert_transport_status']=error.code
    else:
        raise RuntimeError('empty non-alert unexpectedly accepted')
    adapter=Prometheus('http://127.0.0.1:19090',max_age=4)
    try:
        urllib.request.urlopen(urllib.request.Request('http://127.0.0.1:19095/api/assurance/webhook',
                   data=b'{}',headers={'Content-Type':'application/json'}),timeout=1)
    except urllib.error.HTTPError as error:
        assert error.code==403
        result['unauthorized_webhook_status']=error.code
    else:
        raise RuntimeError('unauthenticated webhook accepted')
    result['healthy']=wait(lambda:scrape(1),10)
    target_pin=Endpoint.pin(amf_process.pid,target_executable,host_netns=os.environ['L3_HOST_NETNS'])
    result['original_target']={'pid':target_pin.pid,'start_ticks':target_pin.start_ticks,'netns':target_pin.netns}
    assert amf_process.poll() is None
    assert wait(lambda:get('19093/api/v2/status').get('versionInfo'))
    assert not get('19090/api/v1/alerts')['data']['alerts']
    if args.probe in ('prometheus', 'alertmanager'):
        services[args.probe].kill()
        services[args.probe].wait(timeout=2)
        supervise()
    if args.probe == 'fixture-exit':
        amf_process.kill()
        amf_process.wait(timeout=2)
        supervise()
    if args.probe == 'fixture-response':
        fixture_mode('unavailable')
        def response_failure():
            sample=adapter.latest_joint_scrape_sample()
            return sample['provenance']=='LIVE' and sample['value'][0]['value']==0
        wait(response_failure,3)
        if scrape(0):
            raise RuntimeError('Failed response unexpectedly admitted as zero samples')
        raise RuntimeError('Controlled fixture HTTP failure safely rejected')
    if args.probe == 'receiver':
        server.shutdown()
        thread.join(timeout=2)
        supervise()
    if args.probe == 'transport':
        get('1/api/assurance')
    if args.probe == 'unresponsive':
        services['prometheus'].send_signal(signal.SIGSTOP)
        wait(lambda:scrape(1),3)
    if args.probe == 'runner':
        os.kill(os.getpid(),signal.SIGKILL)
    if args.probe == 'timeout':
        signal.signal(signal.SIGTERM,signal.SIG_IGN)
        time.sleep(60)
    if budget and not args.alarm_evidence:
        # Qualify resource and source continuity without generating an alarm.
        until=boot+budget['deadline_seconds']-budget['phases']['evidence_and_cleanup']
        if until<=time.monotonic():
            raise RuntimeError('Resource phase already expired')
        phase('resource-hold',until-time.monotonic()+2)
        peaks=[]
        last=0
        while time.monotonic()<until:
            sample=wait(lambda:scrape(1) if not get('19090/api/v1/alerts')['data']['alerts'] else None,3)
            if last and not 0<=sample['at']-last<=4:
                raise RuntimeError('Resource hold lost fresh samples')
            if target_generation() != target_pin:
                raise RuntimeError('Resource hold lost target generation')
            last=sample['at']
            peaks.append(sum(f.stat().st_size for f in (root/'prom-data').rglob('*') if f.is_file()))
            if peaks[-1]>64*1024*1024:
                raise RuntimeError('Prometheus storage limit')
            time.sleep(1)
        result['storage_peak']=max(peaks)
        result['samples']=len(peaks)
        result['status']='HEALTHY_RESOURCE_HOLD_PASS'
        raise SystemExit(0)
    if args.alarm_evidence:
        baseline = [result['healthy']['at']]
        while len(baseline) < 3:
            sample = wait(lambda: scrape(1))
            if sample['at'] > baseline[-1]:
                baseline.append(sample['at'])
            supervise()
            time.sleep(.15)
        if get('19090/api/v1/alerts')['data']['alerts']:
            raise RuntimeError('Private rule is not inactive before fault')
        result['healthy_samples']=baseline
        phase('firing',budget['phases']['firing'])
        result['interrupt_at']=time.time()
        result['interrupt_monotonic']=time.monotonic()
        interrupt_target(amf_process)
        result['failed']=wait(lambda:scrape(0))
        if fixture:
            result['fault_http']=fixture_response(True)
        result['pending']=wait(lambda:next((row for row in get('19090/api/v1/alerts')['data']['alerts']
                                           if row['state']=='pending'),None))
        checkpoint('pending')
        def firing():
            if not scrape(0):
                return None
            return next((row for row in get('19090/api/v1/alerts')['data']['alerts']
                         if row['state']=='firing'),None)
        result['firing']=wait(firing,budget['phases']['firing'])
        result['firing_observed_at']=time.time()
        if (result['firing']['activeAt'] != result['pending']['activeAt'] or
                result['firing_observed_at'] - timestamp(result['pending']['activeAt']) < 300):
            raise RuntimeError('Incomplete source firing persistence evidence')
        checkpoint('firing')
        def journal_alarm(status):
            rejected = [row for row in delivery_rejections if row['status'] == 400 and row['diagnostics'].get('status') == status]
            if rejected:
                raise RuntimeError('Authenticated notification rejected: '+rejected[-1]['diagnostics']['predicate'])
            snapshot=get('19095/api/assurance')
            if snapshot['production_executor']!='DISABLED':
                raise RuntimeError('Execution safety contract changed')
            rows=[row for row in snapshot['alarm'] if row['status']==status
                  and row['namespace']==run and row['resource']=='127.0.0.5:9090']
            if len(rows)!=1 or len(snapshot['incident'])!=1:
                return None
            return {'alarm':rows[0],'incident':snapshot['incident'][0],'action':snapshot['action']}
        result['incident']=wait(lambda:journal_alarm('firing'),budget['phases']['firing'])
        result['incident_observed_at']=time.time()
        checkpoint('incident')
        phase('restoration',budget['phases']['restoration'])
        result['restore_at']=time.time()
        restored=restore_target()
        target_pin=Endpoint.pin(restored.pid,target_executable,host_netns=os.environ['L3_HOST_NETNS'])
        result['replacement_target']={'pid':target_pin.pid,'start_ticks':target_pin.start_ticks,'netns':target_pin.netns}
        if (result['original_target']==result['replacement_target']) != fixture:
            raise RuntimeError('Unexpected restoration target generation')
        result['restored']=wait(lambda:scrape(1))
        if fixture:
            result['restored_http']=fixture_response(False)
        retained=wait(lambda:next((row for row in get('19090/api/v1/alerts')['data']['alerts']
                                  if row['state']=='firing'),None))
        result['keep_firing_first']=time.time()
        result['keep_firing_active_at']=retained['activeAt']
        def resolution():
            if not scrape(1) or target_generation()!=target_pin:
                return None
            if get('19090/api/v1/alerts')['data']['alerts']:
                result['keep_firing_last']=time.time()
                return None
            return journal_alarm('resolved')
        result['resolved']=wait(resolution,budget['phases']['restoration'])
        result['resolved_observed_at']=time.time()
        if (result['resolved_observed_at'] - result['restored']['at'] < 120 or
                result['resolved']['alarm']['alarm_id'] != result['incident']['alarm']['alarm_id']):
            raise RuntimeError('Incomplete keep-firing or alarm identity evidence')
        checkpoint('resolved')
        phase('clearance',budget['phases']['clearance'])
        result['clearance_samples']=[]
        def clearance():
            state=recovery_poll()
            if recovery_observer.window is not None:
                _, started, latest = recovery_observer.window
                samples = result['clearance_samples']
                if samples and samples[0] != started:
                    samples.clear()
                if not samples or samples[-1] != latest:
                    samples.append(latest)
            if state=='CLEARED':
                current=journal_alarm('resolved')
                if current is None or current['incident']['state']!='RESOLVED':
                    raise RuntimeError('Alarm cleared without correlated incident resolution')
                if result['clearance_samples'][-1]-result['clearance_samples'][0] < 60:
                    raise RuntimeError('Clearance observation window incomplete')
                return current
            time.sleep(.8)
            return None
        result['cleared']=wait(clearance,budget['phases']['clearance'])
        result['cleared_observed_at']=time.time()
        result['status']='NATIVE_ALERT_LIFECYCLE_PASS'
        checkpoint('cleared')
        raise SystemExit(0)
    phase('fault',10)
    result['interrupt_monotonic']=time.monotonic()
    interrupt_target(amf_process)
    result['failed']=wait(lambda:scrape(0))
    result['pending']=wait(lambda:next((x for x in get('19090/api/v1/alerts')['data']['alerts']
                                       if x['labels']['alertname']==policy and x['state']=='pending'),None))
    assert not get('19093/api/v2/alerts')
    phase('restoration',15)
    if args.probe == 'restoration':
        raise RuntimeError('Controlled restoration failure')
    restored=restore_target()
    result['restored']=wait(lambda:scrape(1))
    assert restored.poll() is None
    target_pin=Endpoint.pin(restored.pid,target_executable,host_netns=os.environ['L3_HOST_NETNS'])
    if fixture and (target_pin.pid, target_pin.start_ticks, target_pin.netns) != tuple(result['original_target'].values()):
        raise RuntimeError('Fixture generation changed')
    wait(lambda:not get('19090/api/v1/alerts')['data']['alerts'])
    result['periodic']=[]
    for index in range(3):
        time.sleep(1.05)
        observation=private_gate.observation('resolved',time.time(),not_before=result['restored']['at'])
        assert recovery_poll()=='UNKNOWN'  # No authenticated incident exists in the short trial.
        result['periodic'].append(observation['timestamp'])
    assert len(set(result['periodic']))==3
    observed=get('19095/api/assurance')
    assert not observed['alarm'] and not observed['incident']
    result['production_executor']=observed['production_executor']
    cg=pathlib.Path('/sys/fs/cgroup'+pathlib.Path('/proc/self/cgroup').read_text().strip().split('::',1)[1])
    result['cgroup']={name:(cg/name).read_text().strip()
                      for name in ('memory.max','memory.peak','memory.events','cpu.max','pids.max')}
    result['namespace']=os.readlink('/proc/self/ns/net')
    result['layer3_alarm_count']=len(observed['alarm'])
    if args.probe == 'evidence':
        raise RuntimeError('Controlled evidence failure')
    result['status']='SHORT_SCRAPE_PASS'
except (OSError, RuntimeError, ValueError) as error:
    result['status']='BLOCKED'
    result['failure']=str(error)
    raise
finally:
    if args.probe == 'cleanup':
        os.kill(os.getpid(),signal.SIGKILL)
    cg=pathlib.Path('/sys/fs/cgroup'+pathlib.Path('/proc/self/cgroup').read_text().strip().split('::',1)[1])
    result['resources']={name:(cg/name).read_text().strip()
                         for name in ('memory.peak','memory.events','cpu.stat')}
    for proc in reversed(procs):
        stop(proc)
    server.shutdown()
    thread.join(timeout=2)
    result['process_exits']=[p.returncode for p in procs]
    result['wall_seconds']=time.monotonic()-boot
    checkpoint('result')
