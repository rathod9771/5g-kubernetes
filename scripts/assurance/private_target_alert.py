"""Corroborate a single disposable Prometheus target before webhook admission."""
from dataclasses import dataclass
import re

from .model import normalize, timestamp


class PrivateAlertRejected(ValueError):
    def __init__(self, predicate, details):
        super().__init__('Private alert rejected: ' + predicate)
        self.details = {**details, 'predicate': predicate}


@dataclass(frozen=True)
class PrivateTargetAlert:
    labels: dict
    prometheus: object
    alerts: object
    check_generation: object

    def __post_init__(self):
        if self.labels.get('alertname') != 'PrometheusTargetDown':
            raise ValueError('Private scrape evidence is qualified only for PrometheusTargetDown')

    def __call__(self, alert, now, *, bind_resolution):
        details = {'experiment': self.labels['cluster'], 'target': self.labels['instance'],
                   'job': self.labels['job'], 'received_at': now}
        state = alert.get('status')
        fingerprint = alert.get('fingerprint')
        details['status'] = state if state in ('firing', 'resolved') else 'invalid'
        raw_end = alert.get('endsAt')
        try:
            start = details['starts_at'] = timestamp(alert.get('startsAt'))
            end = None if state == 'firing' and raw_end == '0001-01-01T00:00:00Z' else timestamp(raw_end)
            details['ends_at'] = end
            details['end_semantics'] = 'open' if end is None else 'finite'
        except (ValueError, TypeError) as error:
            raise PrivateAlertRejected('notification_timestamp_invalid', details) from error
        if not isinstance(fingerprint, str) or not re.fullmatch(r'[0-9a-f]{16}', fingerprint):
            raise PrivateAlertRejected('fingerprint_invalid', details)
        details['fingerprint'] = fingerprint
        if alert.get('labels') != self.labels:
            raise PrivateAlertRejected('notification_labels_mismatch', details)
        if state not in ('firing', 'resolved') or start > now or (end is not None and end < start):
            raise PrivateAlertRejected('notification_lifecycle_invalid', details)
        if (state == 'firing' and end is not None and end < now or
                state == 'resolved' and not 0 <= now - end <= 10):
            raise PrivateAlertRejected('notification_stale', details)
        if self.check_generation() is not True:
            raise PrivateAlertRejected('monitor_generation_changed', details)

        try:
            current = self.alerts()
        except (OSError, KeyError, ValueError, RuntimeError) as error:
            raise PrivateAlertRejected('rule_query_failed', details) from error
        if not isinstance(current, list) or any(not isinstance(row, dict) for row in current):
            raise PrivateAlertRejected('rule_response_invalid', details)
        expected = {key: value for key, value in self.labels.items() if key != 'cluster'}
        matches = [row for row in current if row.get('labels') == expected]
        details['rule_count'], details['rule_matches'] = len(current), len(matches)
        rule = current[0] if len(current) == 1 else {}
        rule_state = rule.get('state')
        details['rule_state'] = rule_state if rule_state in ('firing', 'pending', 'inactive') else 'unknown'
        if state == 'firing':
            if len(current) != 1 or len(matches) != 1:
                raise PrivateAlertRejected('rule_identity_mismatch', details)
            if rule_state != 'firing':
                raise PrivateAlertRejected('rule_not_firing', details)
            try:
                active_at = details['rule_active_at'] = timestamp(rule.get('activeAt'))
            except (ValueError, TypeError) as error:
                raise PrivateAlertRejected('rule_activation_invalid', details) from error
            eligible_at = active_at + 300
            details['source_elapsed'] = now - active_at
            details['onset_offset'] = start - eligible_at
            if now < eligible_at:
                raise PrivateAlertRejected('source_persistence_incomplete', details)
            if not eligible_at - .001 <= start <= eligible_at + 10:
                raise PrivateAlertRejected('notification_onset_mismatch', details)
        elif current:
            raise PrivateAlertRejected('rule_still_active', details)

        pin = bind_resolution(details) if state == 'resolved' else None
        try:
            return self.observation(state, now, not_before=start if state == 'firing' else end,
                                    diagnostics=details)
        finally:
            if state == 'resolved' and bind_resolution(details) != pin:
                raise PrivateAlertRejected('resolution_target_generation_changed', details)

    def scrape_sample(self):
        return self.prometheus.latest_target_sample()

    def scrape_matches(self, sample, state):
        return sample.get('value') == (0 if state == 'firing' else 1)

    def observation(self, state, now, *, not_before, diagnostics=None):
        details = {} if diagnostics is None else diagnostics
        query = self.scrape_sample()
        samples = query.get('value')
        if query.get('provenance') != 'LIVE' or not isinstance(samples, list) or len(samples) != 1:
            raise PrivateAlertRejected('scrape_unavailable', details)
        sample = samples[0]
        target = {key: self.labels[key] for key in ('job', 'instance', 'namespace', 'service')}
        target_metric = {'__name__': 'up', **target}
        try:
            at = details['scrape_at'] = timestamp(sample.get('at'))
        except (ValueError, TypeError) as error:
            raise PrivateAlertRejected('scrape_timestamp_invalid', details) from error
        if sample.get('labels') != target_metric:
            raise PrivateAlertRejected('scrape_target_mismatch', details)
        if not 0 <= now - at <= 4:
            raise PrivateAlertRejected('scrape_stale', details)
        if not self.scrape_matches(sample, state):
            raise PrivateAlertRejected('scrape_state_mismatch', details)
        if self.check_generation() is not True:
            raise PrivateAlertRejected('monitor_generation_changed', details)
        if at < not_before:
            raise PrivateAlertRejected('awaiting_post_resolution_scrape' if state == 'resolved'
                                       else 'scrape_precedes_notification', details)
        return {'labels': self.labels, 'status': state, 'timestamp': at, 'diagnostics': details,
                'service': target['service'], 'source': 'private-prometheus',
                'observations': {'metric_present': True, 'service_degraded': state == 'firing'}}



@dataclass(frozen=True)
class PrivateScrapeFailedAlert(PrivateTargetAlert):
    """Explicit evidence profile for a qualified private zero-sample target."""

    target_generation: object

    def __post_init__(self):
        if self.labels.get('alertname') != 'PrometheusScrapeFailed':
            raise ValueError('Expected PrometheusScrapeFailed policy')

    def scrape_sample(self):
        return self.prometheus.latest_joint_scrape_sample()

    def observation(self, state, now, *, not_before, diagnostics=None):
        details = {} if diagnostics is None else diagnostics
        generation = self.target_generation()
        if generation is None:
            raise PrivateAlertRejected('scrape_target_generation_unavailable', details)
        try:
            return super().observation(state, now, not_before=not_before, diagnostics=details)
        finally:
            if self.target_generation() != generation:
                raise PrivateAlertRejected('scrape_target_generation_changed', details)

    def scrape_matches(self, sample, state):
        count = sample.get('sample_count')
        return (sample.get('value') == 1 and type(count) is int and
                (count == 0 if state == 'firing' else count > 0))


class PrivateTargetRecovery:
    """Track a continuous healthy window for an already authenticated resolution."""

    def __init__(self, gate, target_generation):
        self.gate = gate
        self.target_generation = target_generation
        self.window = None

    def poll(self, engine, now):
        try:
            generation = self.target_generation()
            if generation is None or self.gate.alerts() != []:
                raise ValueError('Private rule or target has not recovered')
            event = self.gate.observation('resolved', now, not_before=0)
            if self.target_generation() != generation:
                raise ValueError('Target changed during a recovery sample')
            key = normalize(event, now)['key']
            with engine.store.read() as db:
                alarm = engine.store.get(db, 'alarm', key)
            if (not alarm or alarm['status'] != 'resolved' or alarm['state'] == 'CLEARED' or
                    alarm.get('upstream_onset') is None or alarm.get('upstream_fingerprint') is None or event['timestamp'] < alarm['condition_since']):
                raise ValueError('No previously authenticated private recovery')
        except (ValueError, TypeError, OSError, KeyError, RuntimeError):
            self.window = None
            return 'UNKNOWN'
        pin = (key, alarm['alarm_id'], alarm['upstream_onset'], alarm['upstream_fingerprint'], generation)
        at = event['timestamp']
        if self.window is None or self.window[0] != pin or not 0 <= at - self.window[2] <= 4:
            self.window = (pin, at, at)
            return 'OBSERVING'
        _, started, last = self.window
        if at == last:
            return 'OBSERVING'
        self.window = (pin, started, at)
        if at - started < engine.catalog[alarm['alarm_type']]['clear_persistence']:
            return 'OBSERVING'
        return engine.ingest(event)['state']
