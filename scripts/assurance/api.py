"""Opt-in authenticated operational writes; reads only the durable observation cache."""
import hmac
import os
from pathlib import Path
import time
from threading import Lock
from flask import Blueprint, request, jsonify
from .store import Store, JournalBusy
from .engine import Engine
from .catalog import load_catalog
from .model import PROTECTED_NS
from .private_target_alert import PrivateAlertRejected
from .simulation import run_scenario, ALL_SCENARIOS


def register(app, cfg_loader, *, private_target_alert=None, private_recovery=None):
    bp=Blueprint('assurance',__name__)
    private_webhook_lock = Lock()
    def engine():
        cfg=cfg_loader()
        return Engine(Store(Path(cfg['RUNTIME_DIR'])/'assurance.sqlite'),load_catalog(),time.time,
                      management=cfg.get('ASSURANCE_MANAGEMENT_ENABLED') is True)
    def authorized(name):
        configured=os.environ.get(name,'')
        supplied=request.headers.get('Authorization','')
        return len(configured)>=32 and hmac.compare_digest(supplied,'Bearer '+configured)
    @bp.errorhandler(JournalBusy)
    def journal_busy(error):return jsonify({'error':str(error),'monitoring_confidence':'UNAVAILABLE','live_auto_enabled':False,'production_executor':'DISABLED'}),503
    @bp.errorhandler(PermissionError)
    def forbidden(error):return jsonify({'error':str(error),'production_executor':'DISABLED'}),403
    @bp.errorhandler(PrivateAlertRejected)
    def private_rejection(error):
        status = 503 if error.details['predicate'] == 'awaiting_post_resolution_scrape' else 400
        return jsonify({'error': str(error), 'diagnostics': error.details}), status
    @bp.errorhandler(ValueError)
    def invalid(error):return jsonify({'error':str(error)}),400
    @bp.get('/api/assurance')
    def snapshot():
        e=engine(); out=e.store.snapshot()
        from .governance import inspect_lock
        out['lifecycle_lock']=inspect_lock(Path(cfg_loader()['RUNTIME_DIR'])/'.lifecycle.lock')
        now=time.time()
        age=now-out['telemetry'].get('observed_at',0)
        out['monitoring_confidence']='UNAVAILABLE' if not out['telemetry'] else 'STALE' if age>120 else 'LIVE'
        if out['monitoring_confidence']=='LIVE' and any(out['telemetry'].get(k,{}).get('provenance')!='LIVE' for k in ('kubernetes','prometheus')):
            out['monitoring_confidence']='UNAVAILABLE'
        out['monitoring_status']=out['telemetry'].get('monitoring_status','UNAVAILABLE')
        for alarm in out['alarm']:
            alarm['stale']=now-alarm['last_seen']>e.catalog[alarm['alarm_type']]['max_age']
        out.update(live_auto_enabled=False,production_executor='DISABLED',protected_ns=sorted(PROTECTED_NS),
            emergency_3gpp='UNAVAILABLE: not end-to-end validated',
            simulations=[s[0] for s in ALL_SCENARIOS],simulation_count=len(ALL_SCENARIOS),
            alarm_policy_count=len(e.catalog),simulation_provenance='SIMULATED',approval_enabled=bool(len(os.environ.get('L3_OPERATOR_TOKEN',''))>=32))
        return jsonify(out)
    @bp.post('/api/assurance/webhook')
    def webhook():
        if not authorized('L3_WEBHOOK_TOKEN'):return jsonify({'error':'Webhook authentication not configured or denied'}),403
        if request.content_length is None or request.content_length>131072:return jsonify({'error':'Bounded body required'}),413
        payload=request.get_json(silent=True)
        if not isinstance(payload,dict) or not isinstance(payload.get('alerts'),list) or len(payload['alerts'])>64:
            raise ValueError('Expected at most 64 alerts')
        # Never trust a synthetic event or simulation label on a production route.
        for alarm in payload['alerts']:
            if not isinstance(alarm,dict):raise ValueError('Alarm must be an object')
            labels=alarm.get('labels',{})
            if not isinstance(labels,dict):raise ValueError('Labels must be an object')
            if alarm.get('provenance','LIVE')!='LIVE' or str(labels.get('simulation','false')).lower() not in ('false','0'):
                raise ValueError('Synthetic events are forbidden on production webhook')
        if private_target_alert is not None:
            if len(payload['alerts']) != 1:
                raise ValueError('Private receiver requires exactly one alert')
            from .model import normalize, timestamp
            raw = payload['alerts'][0]
            with private_webhook_lock:
                now = time.time()
                e = engine()
                def bind_resolution(details):
                    pinned = private_target_alert.labels
                    key = normalize({'labels': pinned, 'service': pinned['service'],
                                     'timestamp': now}, now)['key']
                    with e.store.read() as db:
                        original = e.store.get(db, 'alarm', key)
                    if original is None or original.get('upstream_onset') != details['starts_at']:
                        raise PrivateAlertRejected('journal_resolution_onset_unmatched', details)
                    if original.get('upstream_fingerprint') != details['fingerprint']:
                        raise PrivateAlertRejected('journal_fingerprint_mismatch', details)
                    generation = private_recovery.target_generation() if private_recovery is not None else None
                    if generation is None:
                        raise PrivateAlertRejected('resolution_target_generation_unavailable', details)
                    return generation
                alert = private_target_alert(raw, now, bind_resolution=bind_resolution)
                normalized = normalize(alert, now)
                if normalized['alarm_type'] not in e.catalog:
                    raise ValueError('Alarm absent from reviewed catalog')
                onset = timestamp(raw['startsAt'])
                with e.store.read() as db:
                    prior = e.store.get(db, 'alarm', normalized['key'])
                prior_onset = prior.get('upstream_onset') if prior else None
                if prior is not None and prior.get('upstream_fingerprint') != raw['fingerprint']:
                    raise PrivateAlertRejected('journal_fingerprint_mismatch', alert['diagnostics'])
                if alert['status'] == 'resolved':
                    if prior is None or prior_onset != onset:
                        raise PrivateAlertRejected('journal_resolution_onset_unmatched', alert['diagnostics'])
                    if prior['status'] == 'resolved':
                        return jsonify({'accepted': [prior['key']], 'execution': 'DISABLED'})
                elif prior is not None and (prior_onset is None or onset < prior_onset or
                        onset != prior_onset and prior['state'] != 'CLEARED'):
                    raise PrivateAlertRejected('journal_firing_onset_conflict', alert['diagnostics'])
                result = e.ingest(alert)
                with e.store.transaction() as db:
                    current = e.store.get(db, 'alarm', result['key'])
                    current['upstream_onset'] = onset
                    current['upstream_fingerprint'] = raw['fingerprint']
                    e.store.put(db, 'alarm', result['key'], current)
            return jsonify({'accepted': [result['key']], 'execution': 'DISABLED'})
        e=engine()
        # Prevalidate the entire batch before mutation.
        from .model import normalize
        for alarm in payload['alerts']:
            normalized=normalize(alarm,time.time())
            if normalized['alarm_type'] not in e.catalog:raise ValueError('Alarm absent from reviewed catalog')
        keys=[]
        for alarm in payload['alerts']:
            # Receipt freshness differs from condition onset. A native Alertmanager
            # notification supplies onset but no latest metric sample. Treat it as
            # an upstream alarm assertion; never as independent remediation evidence.
            if 'timestamp' not in alarm:
                from .model import timestamp
                onset=timestamp(alarm.get('startsAt',time.time()))
                alarm={**alarm,'timestamp':onset,'source':'alertmanager'}
                # A delivery does not prove a fresh source sample. Native repeats deduplicate.
                # Read-only collectors provide explicit observation timestamps.
                result=e.ingest(alarm)
                with e.store.transaction() as db:
                    current=e.store.get(db,'alarm',result['key'])
                    current['upstream_onset']=onset
                    e.store.put(db,'alarm',result['key'],current)
                keys.append(result['key'])
            else:
                keys.append(e.ingest(alarm)['key'])
        return jsonify({'accepted':keys,'execution':'DISABLED'})
    @bp.post('/api/assurance/operator')
    def operator():
        if not authorized('L3_OPERATOR_TOKEN'):return jsonify({'error':'Operator authentication not configured or denied'}),403
        if request.content_length is None or request.content_length>8192:return jsonify({'error':'Bounded body required'}),413
        body=request.get_json(silent=True)
        if not isinstance(body,dict):raise ValueError('Expected command object')
        e=engine(); command=body.get('command')
        if command=='control':result=e.control(body.get('mode'),body.get('emergency_stop'))
        elif command=='acknowledge':e.acknowledge(body.get('key'),'authenticated_operator');result={'acknowledged':True}
        elif command=='decision':result=e.decide(body.get('action_id'),body.get('decision'),'authenticated_operator')
        elif command=='function_control':result=e.set_function(body.get('policy'),body.get('enabled'),'authenticated_operator',body.get('expected_revision'))
        elif command=='acknowledgement':result=e.set_acknowledgement(body.get('key'),body.get('acknowledged'),'authenticated_operator',body.get('perceivedSeverity'))
        elif command=='maintenance':result=e.maintenance(body.get('service'),body.get('start'),body.get('end'),'authenticated_operator')
        else:raise ValueError('Unknown operator command')
        return jsonify({'result':result,'production_execution':'DISABLED'})
    @bp.post('/api/assurance/simulate')
    def simulate():
        if not authorized('L3_OPERATOR_TOKEN'):return jsonify({'error':'Operator authentication required'}),403
        body=request.get_json(silent=True)
        if not isinstance(body,dict):raise ValueError('Expected simulation scenario')
        return jsonify(run_scenario(body.get('scenario')))
    def management_engine(allowed=()):
        if not authorized('L3_OPERATOR_TOKEN'):raise PermissionError('Operator authentication required')
        if set(request.args)-set(allowed) or any(len(request.args.getlist(k))!=1 for k in request.args):
            raise ValueError("Unsupported or duplicate management query parameter")
        if cfg_loader().get('ASSURANCE_MANAGEMENT_ENABLED') is not True:
            raise PermissionError('Management extensions require explicit offline opt-in')
        return engine()
    @bp.get('/api/assurance/management/alarms')
    def management_alarms():
        e=management_engine(('after','limit','state'))
        return jsonify(e.alarm_list(after=request.args.get('after',''),limit=int(request.args.get('limit','100')),state=request.args.get('state','all')))
    @bp.get('/api/assurance/management/notifications')
    def management_notifications():
        e=management_engine(('after','limit'))
        return jsonify(e.store.notifications(int(request.args.get('after','0')),int(request.args.get('limit','100'))))
    @bp.get('/api/assurance/management/functions')
    def management_functions():return jsonify(management_engine().function_status())
    @bp.get('/api/assurance/management/actions/<action_id>')
    def management_action(action_id):return jsonify(management_engine().recovery_report(action_id))
    app.register_blueprint(bp)
    if private_recovery is not None:
        if private_recovery.gate is not private_target_alert:
            raise ValueError('Recovery observer must use the same private alert verifier')

        def poll_private_recovery():
            with private_webhook_lock:
                return private_recovery.poll(engine(), time.time())

        return poll_private_recovery
