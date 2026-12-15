"""Independent expected UE identity pins for the disposable harness."""
import hmac


def cell_handle(nci, plmn):
    """Encode a full 36-bit NCI and a 5- or 6-digit PLMN without losing zeros."""
    if type(nci) is not int or not 0 <= nci < 2**36:
        raise ValueError('Invalid NR cell identity')
    if not isinstance(plmn, str) or len(plmn) not in (5, 6) or not plmn.isascii() or not plmn.isdecimal():
        raise ValueError('Invalid PLMN')
    return nci | int(plmn[:3]) << 36 | int(plmn[3:]) << 46 | (len(plmn) - 5) << 56


def subscriber_handle(imsi, key):
    """Use a fresh 32-byte key for every run. Suitable for a single synthetic UE."""
    if not isinstance(key, bytes) or len(key) != 32:
        raise ValueError('Invalid per-run binding key')
    if not isinstance(imsi, str) or len(imsi) != 15 or not imsi.isascii() or not imsi.isdecimal():
        raise ValueError('Invalid synthetic subscriber')
    return int.from_bytes(hmac.digest(key, imsi.encode('ascii'), 'sha256')[:8], 'big')
