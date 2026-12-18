"""Create one synthetic subscriber pair for the private native baseline runner."""

import json
import os
import secrets
from contextlib import ExitStack, contextmanager


@contextmanager
def synthetic_profiles(fixture):
    """Use exclusive files in a supervisor-owned, disposable fixture directory."""
    trial = fixture / "dell-restoration"
    imsi = f"20893{secrets.randbelow(10**10):010d}"
    key, opc = secrets.token_hex(16), secrets.token_hex(16)
    ambr = {direction: {"value": 1, "unit": 3} for direction in ("uplink", "downlink")}
    subscriber = {
        "schema_version": 1,
        "imsi": imsi,
        "security": {"k": key, "opc": opc, "amf": "8000", "sqn": 0},
        "ambr": ambr,
        "slice": [{
            "sst": 1,
            "sd": "010203",
            "default_indicator": True,
            "session": [{
                "name": "internet",
                "type": 3,
                "ambr": ambr,
                "qos": {"index": 9, "arp": {
                    "priority_level": 8,
                    "pre_emption_capability": 1,
                    "pre_emption_vulnerability": 1,
                }},
            }],
        }],
    }
    profile = (
        f'uicc0 = {{\n  imsi = "{imsi}";\n  key = "{key}";\n  opc = "{opc}";\n'
        '  dnn = "internet";\n  nssai_sst = 1;\n  nssai_sd = 0x010203;\n};\n'
    )
    with ExitStack() as cleanup:
        for path, content in (
            (trial / "subscriber.PRIVATE.json", json.dumps(subscriber)),
            (fixture / "ue-synthetic.PRIVATE.conf", profile),
        ):
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            cleanup.callback(path.unlink, missing_ok=True)
            with os.fdopen(descriptor, "w") as file:
                file.write(content)
        yield
