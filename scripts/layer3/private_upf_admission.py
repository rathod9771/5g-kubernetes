"""Run-local authenticated admission for verified native UPF observations."""

import os
import secrets
import time

from flask import Flask

from scripts.assurance.api import register
from scripts.assurance.store import Store


class UpfAdmission:
    """Use the actual Flask webhook and an experiment-private assurance journal.

    Packet verification happens in the owning runner. Calls supply the verdict
    and original observation time from a finalized, generation-checked window.
    """

    def __init__(self, directory, scope, session):
        directory.mkdir(mode=0o700)
        self.token = secrets.token_urlsafe(32)
        os.environ["L3_WEBHOOK_TOKEN"] = self.token
        os.environ.pop("L3_OPERATOR_TOKEN", None)
        app = Flask(__name__)
        register(app, lambda: {"RUNTIME_DIR": directory})
        self.client = app.test_client()
        self.store = Store(directory / "assurance.sqlite")
        self.identity = {
            "alarm_type": "UPFUserPlaneDegraded", "source": "private-native-upf",
            "cluster": "dell-private-native", "namespace": scope,
            "resource": f"{scope}-pdu-{session}", "service": f"{scope}-upf",
        }
        self.last_at = None
        if self.client.post("/api/assurance/webhook", json={"alerts": []}).status_code != 403:
            raise RuntimeError("UPF_WEBHOOK_AUTHENTICATION_BYPASSED")

    def submit(self, decision, observed_at):
        if decision not in ("FORWARDING_LOSS_VERIFIED", "FORWARDING_RESTORED_VERIFIED"):
            raise ValueError("UPF evidence is not an admitted verdict")
        age = time.time() - observed_at
        if (not 0 <= age <= 10 or
                self.last_at is not None and not 0 < observed_at - self.last_at <= 10):
            raise ValueError("UPF telemetry timestamp stale, out of order or discontinuous")
        degraded = decision == "FORWARDING_LOSS_VERIFIED"
        event = {**self.identity, "timestamp": observed_at,
                 "status": "firing" if degraded else "resolved",
                 "observations": {"metric_present": True, "service_degraded": degraded}}
        response = self.client.post("/api/assurance/webhook", json={"alerts": [event]},
                                    headers={"Authorization": "Bearer " + self.token})
        body = response.get_json()
        if (response.status_code != 200 or body.get("execution") != "DISABLED"
                or len(body.get("accepted", [])) != 1):
            raise RuntimeError("UPF_WEBHOOK_ADMISSION_FAILED")
        self.last_at = observed_at
        snapshot = self.store.snapshot()
        [alarm] = snapshot["alarm"]
        return {"accepted": body["accepted"][0], "observed_at": observed_at,
                "alarm_id": alarm["alarm_id"], "correlation_id": alarm["correlation_id"],
                "alarm_state": alarm["state"], "condition_since": alarm["condition_since"],
                "alarm_status": alarm["status"], "incidents": snapshot["incident"],
                "actions": snapshot["action"], "execution": body["execution"]}
