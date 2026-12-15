import os
from pathlib import Path
import subprocess
import sys

import pytest

from scripts.layer3 import native_ue_observer as observer
from scripts.layer3.native_sctp import Endpoint


TUN = {'ifindex': 8, 'ifname': 'oaitun_ue1', 'addr_info': [{'local': '10.45.0.2'}]}


def frames():
    return [
        {'ip.src': '10.77.0.1', 'ip.dst': '10.77.0.2', 'pfcp.msg_type': '50',
         'pfcp.seqno': '7', 'pfcp.ue_ip_addr_ipv4': '10.45.0.2', 'frame.time_epoch': '90'},
        {'ip.src': '10.77.0.2', 'ip.dst': '10.77.0.1', 'pfcp.msg_type': '51',
         'pfcp.seqno': '7', 'pfcp.cause': '1', 'frame.time_epoch': '91'},
    ]


def test_unique_process_owned_session():
    assert observer._session([TUN], {'oaitun_ue1'}, frames(), 100) == observer.Session(
        'oaitun_ue1', 8, '10.45.0.2', 7, 91)
    with pytest.raises(ValueError, match='not uniquely owned'):
        observer._session([TUN], {'oaitun_ue2'}, frames(), 100)


@pytest.mark.parametrize('delta', [
    {'ip.src': '127.0.0.1'}, {'pfcp.seqno': '8'},
    {'frame.time_epoch': '89'}, {'frame.time_epoch': '110'}, {'pfcp.cause': '64'},
])
def test_wrong_or_unaccepted_pfcp_response(delta):
    rows = frames()
    rows[1].update(delta)
    with pytest.raises(ValueError):
        observer._session([TUN], {'oaitun_ue1'}, rows, 100)


def test_stale_and_conflicting_transaction_fail_closed():
    with pytest.raises(ValueError):
        observer._fresh_pfcp(frames(), '10.45.0.2', 115)
    rows = frames()
    rows.append(dict(rows[-1], **{'pfcp.cause': '64'}))
    with pytest.raises(ValueError):
        observer._fresh_pfcp(rows, '10.45.0.2', 100)


def test_pidfd_distinguishes_termination_from_missing_ue_messages(monkeypatch):
    netns = os.readlink('/proc/self/ns/net')
    child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(15)'])
    endpoint = Endpoint(child.pid, 1, Path(sys.executable), netns)
    monkeypatch.setattr(Endpoint, 'pin', lambda *args, **kwargs: endpoint)
    rows = [TUN]
    monkeypatch.setattr(observer, '_address_rows', lambda: rows)
    try:
        with observer.UeObserver(endpoint, host_netns='net:[other]') as collector:
            collector.session = observer.Session('oaitun_ue1', 8, '10.45.0.2', 7, 91)
            assert collector.observe()['process'] == 'RUNNING'
            child.terminate()
            child.wait(timeout=2)
            retained = collector.observe()
            assert retained['process'] == 'EXITED'
            assert retained['local_path'] == 'PRESENT'
            assert retained['rrc'] == retained['registration'] == retained['pdu_current'] == 'UNKNOWN'
            rows.clear()
            assert collector.observe()['local_path'] == 'REMOVED'
            rows.append(dict(TUN, ifindex=9))
            assert collector.observe()['local_path'] == 'UNKNOWN'
    finally:
        if child.poll() is None:
            child.kill()
            child.wait(timeout=2)


@pytest.mark.parametrize('change', ['scope', 'generation', 'stale', 'registration'])
def test_binding_requires_same_live_ue_context(monkeypatch, change):
    from dataclasses import replace

    from scripts.layer3.native_application import Snapshot, Source

    endpoint = Endpoint(100, 10, Path('/fixture/ue'), 'net:[1000]')
    collector = object.__new__(observer.UeObserver)
    collector.session = None
    monkeypatch.setattr(collector, '_pin', lambda: endpoint)
    rrc = Source('ue-rrc', endpoint, 'l3-state-v1', 'review', 'run', 'ue-slot')
    nas = replace(rrc, role='ue-nas')
    connected = Snapshot('ue-rrc', 100, 10, 'net:[1000]', 'l3-state-v1',
                         'run', 'ue-slot', 99, 'CONNECTED')
    registered = replace(connected, role='ue-nas', state='REGISTERED')
    if change == 'scope':
        nas = replace(nas, association='different-ue')
        registered = replace(registered, association='different-ue')
    elif change == 'generation':
        registered = replace(registered, start_ticks=9)
    elif change == 'stale':
        registered = replace(registered, observed_at=70)
    else:
        registered = replace(registered, state='DEREGISTERED')
    with pytest.raises(ValueError, match='Fresh verified UE'):
        collector.bind((rrc, connected), (nas, registered), frames(), clock=lambda: 100)


def network_fixture():
    eps = [Endpoint(i, 10, Path(f'/fixture/{i}'), 'net:[1000]') for i in range(1, 5)]
    ran = observer.RanUe(eps[1], 1, 6733824, 7, 19)
    amf = observer.CoreUe(eps[2], 2, 7, 19, 393)
    smf = observer.PduContext(eps[3], 3, 393, 1, 30, 31, '10.45.0.2')
    session = observer.Session('oaitun_ue1', 8, '10.45.0.2', 7, 91)
    binding = observer.NetworkBinding('run', eps[0], ran, amf, smf, session)
    samples = [observer.ContextSample('run', ran, 99, 'RELEASED'),
               observer.ContextSample('run', amf, 99, 'REGISTERED', 'IDLE'),
               observer.ContextSample('run', smf, 99, 'ESTABLISHED')]
    return binding, session, samples, eps[1:]


def test_network_contexts_can_retain_registration_and_session_after_rrc_release():
    binding, session, samples, endpoints = network_fixture()
    assert observer.project_network_context(binding, session, samples, current_endpoints=endpoints, now=100) == {
        'rrc': 'RELEASED', 'registration': 'REGISTERED', 'connection': 'IDLE', 'pdu_current': 'ESTABLISHED'}


@pytest.mark.parametrize('change', ['missing', 'stale', 'conflict', 'reuse', 'restart', 'session', 'cell', 'subscriber', 'run', 'new-pfcp', 'ngap-id'])
def test_network_context_projection_rejects_unbound_updates(change):
    from dataclasses import replace
    binding, session, samples, endpoints = network_fixture()
    if change == 'missing':
        samples.pop()
    elif change == 'stale':
        samples[0] = replace(samples[0], observed_at=50)
    elif change == 'conflict':
        samples[1] = replace(samples[0], state='CONNECTED')
    elif change == 'reuse':
        samples[0] = replace(samples[0], context=replace(binding.ran, context_generation=9))
    elif change == 'restart':
        endpoints[1] = replace(endpoints[1], start_ticks=11)
    elif change == 'session':
        samples[2] = replace(samples[2], context=replace(binding.smf, smf_seid=40))
    elif change == 'cell':
        samples[0] = replace(samples[0], context=replace(binding.ran, cell_handle=123))
    elif change == 'subscriber':
        samples[1] = replace(samples[1], context=replace(binding.amf, subscriber_tag=394))
    elif change == 'new-pfcp':
        session = replace(session, pfcp_sequence=8, response_at=95)
    elif change == 'ngap-id':
        amf = replace(binding.amf, amf_ue_ngap_id=55)
        binding = replace(binding, amf=amf)
        samples[1] = replace(samples[1], context=amf)
    else:
        samples[0] = replace(samples[0], scope='previous-run')
    assert set(observer.project_network_context(
        binding, session, samples, current_endpoints=endpoints, now=100).values()) == {'UNKNOWN'}


def test_wire_ngap_pair_collapses_only_exact_repetitions():
    row = {'ngap.RAN_UE_NGAP_ID': '0,0', 'ngap.AMF_UE_NGAP_ID': '1,1'}
    assert observer.wire_ngap_pair([row, dict(row, **{'ngap.AMF_UE_NGAP_ID': '1'})]) == (0, 1)
    with pytest.raises(ValueError, match='Ambiguous'):
        observer.wire_ngap_pair([dict(row, **{'ngap.RAN_UE_NGAP_ID': '0,7'})])
    with pytest.raises(ValueError, match='conflicting'):
        observer.wire_ngap_pair([row, dict(row, **{'ngap.AMF_UE_NGAP_ID': '2'})])


@pytest.mark.parametrize('case,expected', [
    ('valid', ('RETIRED', 'ACTIVE')),
    ('retained', ('ACTIVE', 'REPLACEMENT_CANDIDATE')),
    ('retiring', ('RETIRING', 'REPLACEMENT_CANDIDATE')),
    ('missing', ('RETIRED', 'REPLACEMENT_CANDIDATE')),
    ('reuse', ('RETIRED', 'ACTIVE')),
    ('conflicting', ('UNKNOWN', 'UNKNOWN')),
    ('owner-restart', ('UNKNOWN', 'UNKNOWN')),
    ('no-ue-restart', ('UNKNOWN', 'UNKNOWN')),
    ('subscriber', ('UNKNOWN', 'UNKNOWN')),
    ('psi', ('UNKNOWN', 'UNKNOWN')),
    ('stale-pfcp', ('UNKNOWN', 'UNKNOWN')),
    ('replay', ('UNKNOWN', 'UNKNOWN')),
    ('no-setup-response', ('UNKNOWN', 'UNKNOWN')),
    ('concurrent', ('UNKNOWN', 'UNKNOWN')),
    ('smf-retained', ('RETIRED', 'REPLACEMENT_CANDIDATE')),
    ('smf-conflict', ('UNKNOWN', 'UNKNOWN')),
    ('missing-cu', ('UNKNOWN', 'REPLACEMENT_CANDIDATE')),
    ('missing-amf', ('UNKNOWN', 'REPLACEMENT_CANDIDATE')),
    ('stale-smf', ('UNKNOWN', 'UNKNOWN')),
    ('duplicate-receipt', ('UNKNOWN', 'UNKNOWN')),
])
def test_reconcile_replacement(case, expected):
    from dataclasses import replace

    old, session, _, endpoints = network_fixture()
    ran_id, amf_id = (7, 19) if case == 'reuse' else (8, 20)
    subscriber = 394 if case == 'subscriber' else 393
    ran = replace(old.ran, context_generation=4, ran_ue_ngap_id=ran_id, amf_ue_ngap_id=amf_id)
    amf = replace(old.amf, context_generation=5, ran_ue_ngap_id=ran_id,
                  amf_ue_ngap_id=amf_id, subscriber_tag=subscriber)
    smf = replace(old.smf, context_generation=6, subscriber_tag=subscriber,
                  psi=2 if case == 'psi' else 1, smf_seid=32, upf_seid=33)
    ue = old.ue if case == 'no-ue-restart' else replace(old.ue, start_ticks=11)
    session = replace(session, pfcp_sequence=8, response_at=91 if case == 'stale-pfcp' else 97)
    if case in ('smf-retained', 'smf-conflict'):
        smf, session = old.smf, old.session
    candidate = observer.NetworkBinding('run', ue, ran, amf, smf, session)
    samples = [observer.ContextSample('run', ran, 99, 'CONNECTED'),
               observer.ContextSample('run', amf, 99, 'REGISTERED', 'CONNECTED'),
               observer.ContextSample('run', smf, 99, 'ESTABLISHED')]
    old_states = [observer.ContextSample('run', context, 96, 'RETIRED')
                  for context in (old.ran, old.amf, old.smf)]
    setup = {'ngap.procedureCode': '14', 'ngap.RAN_UE_NGAP_ID': str(ran_id),
             'ngap.AMF_UE_NGAP_ID': str(amf_id)}
    rows = [dict(setup, **{'ngap.procedureCode': '20', 'frame.time_epoch': '94',
                           'ngap.RAN_UE_NGAP_ID': '7', 'ngap.AMF_UE_NGAP_ID': '19'}),
            dict(setup, **{'ngap.initiatingMessage_element': '1',
                           'frame.time_epoch': '92' if case == 'replay' else '95'}),
            dict(setup, **{'ngap.successfulOutcome_element': '1', 'frame.time_epoch': '96'})]
    pfcp = frames()
    pfcp[0].update({'pfcp.seqno': '8', 'frame.time_epoch': '96', 'pfcp.seid': '0x0,0x20'})
    pfcp[1].update({'pfcp.seqno': '8', 'frame.time_epoch': '97', 'pfcp.seid': '0x20,0x21'})
    rows.extend(pfcp)
    if case in ('missing', 'retained', 'retiring', 'smf-retained'):
        old_states.pop()
    if case in ('retained', 'retiring'):
        old_states[0] = replace(old_states[0], state='ACTIVE' if case == 'retained' else 'RETIRING')
    if case == 'conflicting':
        rows.append(dict(rows[2], **{'ngap.AMF_UE_NGAP_ID': '21'}))
    if case == 'owner-restart':
        endpoints[0] = replace(endpoints[0], start_ticks=11)
    if case == 'no-setup-response':
        rows.pop(2)
    if case == 'concurrent':
        samples.append(observer.ContextSample('run', old.ran, 99, 'CONNECTED'))
    if case == 'missing-cu':
        old_states.pop(0)
    if case == 'missing-amf':
        old_states.pop(1)
    if case == 'stale-smf':
        samples[2] = replace(samples[2], observed_at=88)
    if case == 'duplicate-receipt':
        old_states.append(old_states[0])
    result = observer.reconcile_replacement(old, candidate, session, samples, old_states,
                                            current_endpoints=endpoints, now=100, restart_at=93,
                                            wire_rows=rows)
    assert (result['previous'], result['replacement']) == expected
    if case == 'smf-retained':
        assert result['pdu_session'] == 'RETAINED'
    if case == 'smf-conflict':
        assert result['pdu_session'] == 'UNKNOWN'
    if case == 'valid':
        assert result['pdu_session'] == 'RE_ESTABLISHED'


@pytest.mark.parametrize('change', ['valid', 'wrong-smf', 'wrong-upf', 'wrong-sequence', 'ambiguous'])
def test_pfcp_owner_ids_bind_to_the_accepted_transaction(change):
    from dataclasses import replace

    binding, session, _, _ = network_fixture()
    rows = frames()
    rows[0]['pfcp.seid'] = '0x0,0x1e'
    rows[1]['pfcp.seid'] = '0x1e,0x1f'
    owner = binding.smf
    if change == 'wrong-smf':
        owner = replace(owner, smf_seid=31)
    elif change == 'wrong-upf':
        owner = replace(owner, upf_seid=30)
    elif change == 'wrong-sequence':
        session = replace(session, pfcp_sequence=8)
    elif change == 'ambiguous':
        rows.append(dict(rows[1], **{'pfcp.seid': '0x1e,0x20'}))
    assert observer.verify_pfcp_owner(session, owner, rows, now=100) is (change == 'valid')


def test_connected_path_corroboration_never_substitutes_for_ue_nas():
    from dataclasses import replace

    binding, session, samples, endpoints = network_fixture()
    samples[0] = replace(samples[0], state="CONNECTED")
    samples[1] = replace(samples[1], cm_state="CONNECTED")
    path = observer.OwnedPath(binding.ue, session, 99)
    window = observer.ForwardingWindow(binding.scope, session, 94, 99, 2, 2, True)
    def project(current_path=path, forwarding=window, now=100):
        return observer.project_connected_path(binding, current_path, samples, forwarding,
                                               current_endpoints=endpoints, now=now)
    assert project() == {"path_continuity": "CORROBORATED", "ue_nas": "UNKNOWN"}
    assert project(now=106)["path_continuity"] == "UNKNOWN"
    assert project(forwarding=replace(window, complete=False))["path_continuity"] == "UNKNOWN"
    assert project(forwarding=replace(window, downlink_matches=0))["path_continuity"] == "UNKNOWN"
    replacement = replace(binding.ue, start_ticks=binding.ue.start_ticks + 1)
    assert project(current_path=replace(path, endpoint=replacement))["path_continuity"] == "UNKNOWN"


def test_retained_owner_keeps_original_pfcp_event_and_rejects_later_teardown():
    from dataclasses import replace

    binding, session, _, _ = network_fixture()
    path = observer.OwnedPath(binding.ue, session, 134)
    original = frames()
    assert observer.validate_retained_owner(
        binding, binding, path, original, checked_since=100, now=135) == binding
    with pytest.raises(ValueError, match="IDENTITY_CHANGED"):
        observer.validate_retained_owner(
            binding, replace(binding, smf=replace(binding.smf, upf_seid=99)),
            path, original, checked_since=100, now=135)
    release = {"pfcp.msg_type": "54", "ip.src": "10.77.0.1", "ip.dst": "10.77.0.2",
               "frame.time_epoch": "133"}
    with pytest.raises(ValueError, match="PFCP_CONTEXT_CHANGED"):
        observer.validate_retained_owner(
            binding, binding, path, [*original, release], checked_since=100, now=135)
