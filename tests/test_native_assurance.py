import hashlib
import json

import pytest

from scripts.assurance.model import normalize
from scripts.layer3.native_assurance import NativeScope, project_capture, replay_receipt


@pytest.fixture
def scope():
    return NativeScope('cran-srsran', 'isolated-run', 'cell-1', 'ue-1', '10.45.0.2')


def packet(at=99, src='127.0.0.3', dst='127.0.0.4', **fields):
    return {'frame.time_epoch': str(at), 'ip.src': src, 'ip.dst': dst, **fields}


def setup(**kwargs):
    return packet(**kwargs, **{'f1ap.procedureCode': '1', 'f1ap.successfulOutcome_element': '1'})


def test_setup_event_never_establishes_current_state(scope):
    result = project_capture([setup()], scope, received_at=100)
    row, = result['observations']
    assert (row['source'], row['destination'], row['result']) == ('127.0.0.3', '127.0.0.4', 'ACCEPTED')
    assert row['ue'] is None
    assert all(value is None for value in result['current_state'].values())
    with pytest.raises(ValueError, match='Synthetic event'):
        normalize(row, 100)


@pytest.mark.parametrize(('rows', 'message'), [
    ([setup(src='127.0.0.5')], 'endpoint mismatch'),
    ([setup(dst='127.0.0.5')], 'endpoint mismatch'),
    ([setup(at=89)], 'Stale'),
    ([setup(at=101)], 'timestamp order'),
    ([setup(at=99), setup(at=98)], 'timestamp order'),
    ([setup(), setup()], 'Repeated'),
    ([{'ip.src': '127.0.0.3'}], 'capture timestamp'),
    ([packet(**{'f1ap.procedureCode': '1', 'f1ap.successfulOutcome_element': '1',
                'f1ap.unsuccessfulOutcome_element': '1'})], 'Conflicting'),
])
def test_invalid_observations_fail_closed(scope, rows, message):
    with pytest.raises(ValueError, match=message):
        project_capture(rows, scope, received_at=100)


def test_setup_rejection_retains_only_exchange_result(scope):
    row = packet(**{'f1ap.procedureCode': '1', 'f1ap.unsuccessfulOutcome_element': '1'})
    result = project_capture([row], scope, received_at=100)
    assert result['observations'][0]['result'] == 'REJECTED'
    assert result['current_state']['f1_association'] is None


def test_wrong_ue_address_never_maps_to_scope(scope):
    row = packet(src='10.77.0.1,10.45.0.3', dst='10.77.0.2,10.45.0.1',
                 **{'udp.dstport': '2152', 'gtp.message': '0xff'})
    assert project_capture([row], scope, received_at=100)['observations'] == []


def test_pfcp_response_without_transaction_id_only_binds_peers(scope):
    row = packet(src='10.77.0.2', dst='10.77.0.1',
                 **{'pfcp.msg_type': '51', 'pfcp.cause': '64'})
    result = project_capture([row], scope, received_at=100)
    assert result['observations'][0]['result'] == 'REJECTED'
    assert result['observations'][0]['ue'] is None
    assert result['current_state']['pdu_established'] is None


def test_historical_pin_ordering_and_provenance(tmp_path, scope):
    path = tmp_path / 'receipt.json'
    content = json.dumps({'first_phase': {'decoded_protocol_metadata': [setup(at=4), setup(at=3)]}}).encode()
    path.write_bytes(content)
    pin = hashlib.sha256(content).hexdigest()
    result = replay_receipt(path, pin, scope, received_at=100)
    assert [row['observed_at'] for row in result['observations']] == [3, 4]
    assert {row['provenance'] for row in result['observations']} == {'HISTORICAL'}
    path.write_bytes(content + b' ')
    with pytest.raises(ValueError, match='integrity'):
        replay_receipt(path, pin, scope, received_at=100)


@pytest.mark.parametrize('architecture,port', [('cran-srsran', '2152'), ('cran-oai', '38472')])
def test_f1u_uses_profile_specific_port(architecture, port):
    scope = NativeScope(architecture, 'run', 'cell-1', 'ue-1', '10.45.0.2')
    row = packet(**{'udp.srcport': port, 'udp.dstport': port, 'gtp.message': '0xff'})
    assert project_capture([row], scope, received_at=100)['observations'][0]['event'] == 'f1u_gpdu'


def test_live_cursor_rejects_cross_batch_replay(scope):
    from scripts.layer3.native_assurance import NativeCaptureCursor

    cursor = NativeCaptureCursor(scope, started_at=98)
    first = dict(setup(at=99), **{'frame.number': '10'})
    cursor.consume([first], received_at=100)
    with pytest.raises(ValueError, match='replay'):
        cursor.consume([first], received_at=100)
    second = dict(first, **{'frame.number': '11'})
    assert cursor.consume([second], received_at=100)['last_packet_at'] == 99
