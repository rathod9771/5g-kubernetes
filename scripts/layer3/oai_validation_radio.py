"""Offline metadata for the pinned OAI RFSIM fixture, never a live configurator."""
import re


def metadata(config):
    def one(name):
        values = re.findall(r'\b' + re.escape(name) + r'\s*=\s*([0-9]+)\s*[;,]', config)
        if len(values) != 1:
            raise ValueError('Missing or ambiguous radio field: ' + name)
        return int(values[0])
    ssb, point, prbs = (one(x) for x in ('absoluteFrequencySSB', 'dl_absoluteFrequencyPointA', 'dl_carrierBandwidth'))
    if (one('dl_frequencyBand'), one('dl_subcarrierSpacing'), one('referenceSubcarrierSpacing'), prbs) != (78, 1, 1, 106):
        raise ValueError('Unreviewed pinned OAI radio profile')
    if (ssb, point) != (630048, 628776):
        raise ValueError('Unreviewed OAI frequencies')
    # 3GPP global frequency raster above 3 GHz: 15 kHz per NR-ARFCN.
    point_hz = 3_000_000_000 + (point - 600000) * 15000
    ssb_hz = 3_000_000_000 + (ssb - 600000) * 15000
    center = point_hz + prbs * 12 * 30000 // 2
    offset = ssb_hz - 120 * 30000 - point_hz
    if offset % 30000:
        raise ValueError('Unaligned SSB')
    return {'source': 'Exact private DU configuration, not srsRAN reference metadata',
            'band': 78, 'duplex': 'TDD', 'scs_hz': 30000, 'prbs': prbs,
            'channel_bandwidth_MHz': 40, 'point_a_arfcn': point, 'ssb_arfcn': ssb,
            'grid_point_a_hz': point_hz, 'center_hz': center,
            'ssb_center_hz': ssb_hz, 'ssb_start_subcarrier': offset // 30000}


def f1_user_plane(rows):
    """Require six decoded F1-U G-PDUs each way in the isolated single-UE fixture.

    End-to-end ICMP/NG-U checks remain independently required by the qualifier.
    F1-U payload is not asserted to be decrypted ICMP.
    """
    counts = {('127.0.0.4', '127.0.0.3'): 0, ('127.0.0.3', '127.0.0.4'): 0}
    for row in rows:
        pair = (row.get('ip.src', '').split(',')[0], row.get('ip.dst', '').split(',')[0])
        if (pair in counts and '0xff' in row.get('gtp.message', '').split(',')
                and row.get('udp.srcport', '').split(',')[0] == '38472'
                and row.get('udp.dstport', '').split(',')[0] == '38472'):
            counts[pair] += 1
    return all(value >= 6 for value in counts.values())
