from copy import deepcopy
from types import SimpleNamespace

import pytest
from flask import Flask

from scripts.assurance.api import register
from scripts.assurance.private_target_alert import PrivateTargetAlert, PrivateTargetRecovery
from scripts.assurance.store import Store


@pytest.fixture
def private_receiver(tmp_path, monkeypatch):
    clock = SimpleNamespace(now=1000)
    monkeypatch.setattr('scripts.assurance.api.time.time', lambda: clock.now)
    monkeypatch.setenv('L3_WEBHOOK_TOKEN', 'x' * 40)
    target = dict(job='private-amf', instance='127.0.0.5:9090', namespace='run-1', service='amf')
    labels = dict(target, cluster='run-1', alertname='PrometheusTargetDown', severity='WARNING',
                  assurance='layer3', simulation='false')
    local = {k: v for k, v in labels.items() if k != 'cluster'}
    source = SimpleNamespace(target='amf-1', generation=True, alerts=[dict(labels=local, state='firing', activeAt=698)],
                             scrape=dict(provenance='LIVE', value=[dict(at=999, labels={'__name__': 'up', **target}, value=0)]))
    gate = PrivateTargetAlert(labels, SimpleNamespace(latest_target_sample=lambda: source.scrape),
                              lambda: source.alerts, lambda: source.generation)
    app = Flask(__name__)
    source.poll = register(app, lambda: {'RUNTIME_DIR': tmp_path}, private_target_alert=gate,
                           private_recovery=PrivateTargetRecovery(gate, lambda: source.target))
    alert = dict(labels=deepcopy(labels), status='firing', startsAt=998, endsAt=1020, fingerprint='1'*16)
    def send(token='x' * 40):
        headers = {'Authorization': 'Bearer ' + token} if token else {}
        return app.test_client().post('/api/assurance/webhook', json={'alerts': [alert]}, headers=headers)
    return send, alert, source, clock, Store(tmp_path/'assurance.sqlite')


@pytest.mark.parametrize('case', ['missing-auth','wrong-auth','target','experiment','conflict',
                                 'stale','missing-sample','stale-sample','pending','restarted'])
def test_private_webhook_rejects_uncorroborated_delivery(private_receiver, case):
    send, alert, source, _, store = private_receiver
    token = 'x' * 40
    if case in ('missing-auth', 'wrong-auth'):
        token = '' if case == 'missing-auth' else 'z' * 40
    elif case in ('target', 'experiment', 'conflict'):
        alert['labels'][{'target':'instance', 'experiment':'cluster', 'conflict':'ns_id'}[case]] = 'wrong'
    elif case == 'stale':
        alert.update(endsAt=999)
    elif case == 'missing-sample':
        source.scrape['value'].clear()
    elif case == 'stale-sample':
        source.scrape['value'][0]['at'] = 995
    elif case == 'pending':
        source.alerts[0]['state'] = 'pending'
    else:
        source.generation = False
    assert send(token).status_code == (403 if case.endswith('auth') else 400)
    assert not store.snapshot()['alarm']


def test_private_webhook_duplicates_and_corroborated_recovery(private_receiver):
    send, alert, source, clock, store = private_receiver
    assert send().status_code == send().status_code == 200
    assert len(store.snapshot()['incident']) == 1
    alert.update(status='resolved', endsAt=1000)
    assert send().status_code == 400
    source.alerts.clear()
    clock.now = 1001
    source.scrape['value'][0].update(at=1001, value=1)
    alert['startsAt'] = 997
    assert send().status_code == 400
    alert['startsAt'] = 998
    assert send().status_code == 200
    assert store.snapshot()['alarm'][0]['state'] != 'CLEARED'



def test_target_scrape_query_keeps_value_and_source_time_together():
    from scripts.assurance.adapters import Prometheus

    def reply(url):
        assert url.endswith('query=up%5B4s%5D')
        return dict(status='success', data=dict(resultType='matrix', result=[
            dict(metric={'job': 'private-amf'}, values=[[997, '1'], [999, '0']]),
        ]))

    sample, = Prometheus('http://127.0.0.1', transport=reply, clock=lambda: 1000).latest_target_sample()['value']
    assert sample == {'at': 999, 'value': 0, 'labels': {'job': 'private-amf'}}



@pytest.mark.parametrize('interrupt', ['none', 'missing', 'stale', 'target-restart', 'keep-firing', 'gap'])
def test_private_clearance_requires_continuous_recovery(private_receiver, interrupt):
    send, alert, source, clock, store = private_receiver
    assert send().status_code == 200
    alert.update(status='resolved', endsAt=1000)
    source.alerts.clear()
    sample = source.scrape['value'][0]
    sample.update(at=1000, value=1)
    assert send().status_code == 200
    assert source.poll() == 'OBSERVING'
    for seconds in range(1, 61):
        clock.now = 1000 + seconds
        sample['at'] = clock.now
        if seconds == 10:
            if interrupt == 'target-restart':
                source.target = 'amf-2'
            if interrupt == 'missing':
                source.scrape['value'] = []
            if interrupt == 'stale':
                sample['at'] -= 5
            if interrupt == 'keep-firing':
                source.alerts[:] = [{'state': 'firing'}]
        if interrupt != 'gap' or not 10 <= seconds < 16:
            source.poll()
        source.alerts.clear()
        source.scrape['value'] = [sample]
    assert (store.snapshot()['alarm'][0]['state'] == 'CLEARED') == (interrupt == 'none')



def test_alertmanager_open_end_is_only_valid_for_corroborated_firing(private_receiver):
    send, alert, source, _, store = private_receiver
    alert['endsAt'] = '0001-01-01T00:00:00Z'
    source.alerts[0]['state'] = 'pending'
    assert send().status_code == 400
    source.alerts[0]['state'] = 'firing'
    assert send().status_code == 200
    alert['status'] = 'resolved'
    assert send().status_code == 400
    assert store.snapshot()['alarm'][0]['status'] == 'firing'



def test_reporting_precision_cannot_shorten_source_persistence(private_receiver):
    send, alert, source, clock, store = private_receiver
    source.alerts[0]['activeAt'] = 698.000001
    assert send().status_code == 200
    clock.now = 998
    source.scrape['value'][0]['at'] = 998
    assert send().status_code == 400
    assert len(store.snapshot()['incident']) == 1


@pytest.mark.parametrize(('case', 'predicate'), [
    ('pending', 'rule_not_firing'),
    ('inactive', 'rule_not_firing'),
    ('missing-rule', 'rule_identity_mismatch'),
    ('premature', 'source_persistence_incomplete'),
    ('wrong-onset', 'notification_onset_mismatch'),
    ('old-scrape', 'scrape_stale'),
    ('invalid-fingerprint', 'fingerprint_invalid'),
])
def test_private_rejection_diagnostics_are_allowlisted(private_receiver, case, predicate):
    send, alert, source, _, store = private_receiver
    alert['annotations'] = {'fixture-secret': 'never-record-this'}
    if case in ('pending', 'inactive'):
        source.alerts[0]['state'] = case
    elif case == 'missing-rule':
        source.alerts.clear()
    elif case == 'premature':
        source.alerts[0]['activeAt'] = 701
    elif case == 'wrong-onset':
        alert['startsAt'] = 997
    elif case == 'old-scrape':
        source.scrape['value'][0]['at'] = 995
    else:
        alert['fingerprint'] = 'never-record-this'
    response = send()
    assert response.status_code == 400
    assert response.json['diagnostics']['predicate'] == predicate
    assert response.json['diagnostics']['experiment'] == 'run-1'
    assert 'never-record-this' not in response.get_data(as_text=True)
    assert not store.snapshot()['alarm']



def test_resolution_waits_for_a_real_post_resolution_scrape(private_receiver):
    send, alert, source, clock, store = private_receiver
    assert send().status_code == 200
    alert.update(status='resolved', endsAt=1000)
    source.alerts.clear()
    clock.now = 1000.1
    sample = source.scrape['value'][0]
    sample.update(at=999.7, value=1)
    response = send()
    assert response.status_code == 503
    assert response.json['diagnostics']['predicate'] == 'awaiting_post_resolution_scrape'
    assert store.snapshot()['alarm'][0]['status'] == 'firing'
    clock.now = 1001
    sample['at'] = 1001
    assert send().status_code == 200
    assert store.snapshot()['alarm'][0]['state'] != 'CLEARED'


@pytest.mark.parametrize(('field', 'value', 'predicate'), [
    ('fingerprint', '2'*16, 'journal_fingerprint_mismatch'),
    ('startsAt', 997, 'journal_resolution_onset_unmatched'),
    ('generation', None, 'resolution_target_generation_unavailable'),
])
def test_resolution_identity_errors_are_permanent_even_when_scrape_is_early(private_receiver, field, value, predicate):
    send, alert, source, clock, store = private_receiver
    assert send().status_code == 200
    alert.update(status='resolved', endsAt=1000)
    source.alerts.clear()
    clock.now = 1000.1
    source.scrape['value'][0].update(at=999.7, value=1)
    if field == 'generation':
        source.target = value
    else:
        alert[field] = value
    response = send()
    assert response.status_code == 400
    assert response.json['diagnostics']['predicate'] == predicate
    assert store.snapshot()['alarm'][0]['status'] == 'firing'


def test_target_down_corroborator_cannot_be_relabeled_as_scrape_failed():
    with pytest.raises(ValueError, match='qualified only for PrometheusTargetDown'):
        PrivateTargetAlert({'alertname': 'PrometheusScrapeFailed'}, None, None, None)


@pytest.mark.parametrize('case', ['valid', 'down', 'nonempty', 'mismatched-instance',
                                 'wrong-target', 'different-time', 'missing', 'stale',
                                 'query-error', 'pending', 'onset', 'auth', 'generation'])
def test_scrape_failed_webhook_requires_independent_joint_sample(private_receiver, case, tmp_path):
    from scripts.assurance.adapters import Prometheus
    from scripts.assurance.private_target_alert import PrivateScrapeFailedAlert

    _, alert, source, clock, store = private_receiver
    alert['labels']['alertname'] = 'PrometheusScrapeFailed'
    source.alerts[0]['labels']['alertname'] = 'PrometheusScrapeFailed'
    target = {key: alert['labels'][key] for key in ('job', 'instance', 'namespace', 'service')}
    rows = [dict(metric={'__name__': 'up', **target}, values=[[999, '1']]),
            dict(metric={'__name__': 'scrape_samples_scraped', **target}, values=[[999, '0']])]

    def query(url):
        if case == 'query-error':
            raise OSError('test source unavailable')
        return dict(status='success', data=dict(resultType='matrix', result=rows))

    gate = PrivateScrapeFailedAlert(alert['labels'], Prometheus('http://127.0.0.1', query, lambda: clock.now),
                                    lambda: source.alerts, lambda: source.generation, lambda: source.target)
    app = Flask(__name__)
    poll = register(app, lambda: {'RUNTIME_DIR': tmp_path}, private_target_alert=gate,
                    private_recovery=PrivateTargetRecovery(gate, lambda: source.target))
    client = app.test_client()
    headers = {'Authorization': 'Bearer ' + ('z' if case == 'auth' else 'x') * 40}

    def send():
        return client.post('/api/assurance/webhook', json={'alerts': [alert]}, headers=headers)

    if case == 'down':
        rows[0]['values'][0][1] = '0'
    elif case == 'nonempty':
        rows[1]['values'][0][1] = '9'
    elif case == 'mismatched-instance':
        rows[1]['metric']['instance'] = 'wrong'
    elif case == 'wrong-target':
        for row in rows:
            row['metric']['job'] = 'wrong'
    elif case == 'different-time':
        rows[1]['values'][0][0] = 998
    elif case == 'missing':
        rows.pop()
    elif case == 'stale':
        for row in rows:
            row['values'][0][0] = 995
    elif case == 'pending':
        source.alerts[0]['state'] = 'pending'
    elif case == 'onset':
        alert['startsAt'] = 997
    elif case == 'generation':
        source.target = None
    if case != 'valid':
        assert send().status_code == (403 if case == 'auth' else 400)
        assert not store.snapshot()['alarm']
        return
    assert send().status_code == send().status_code == 200
    assert len(store.snapshot()['incident']) == 1
    alert.update(status='resolved', endsAt=1000)
    assert send().status_code == 400
    source.alerts.clear()
    clock.now = 1001
    for row in rows:
        row['values'][0][0] = 1001
    assert send().status_code == 400  # up=1 alone does not corroborate recovery.
    rows[1]['values'][0][1] = '1'
    alert['fingerprint'] = '2' * 16
    assert send().status_code == 400
    alert['fingerprint'] = '1' * 16
    assert send().status_code == send().status_code == 200
    assert poll() == 'OBSERVING'
    for second in range(1002, 1067):
        clock.now = second
        for row in rows:
            row['values'][0][0] = second
        if not 1010 <= second <= 1015:
            poll()
    assert store.snapshot()['alarm'][0]['state'] != 'CLEARED'
    for second in range(1067, 1077):
        clock.now = second
        for row in rows:
            row['values'][0][0] = second
        poll()
    assert store.snapshot()['alarm'][0]['state'] == 'CLEARED'
