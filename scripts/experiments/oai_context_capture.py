"""Bounded private SCTP observation in a verified disposable kind cluster."""
from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import time

from ue_context_wire import qualify

@contextmanager
def context_capture(sh, cluster, cu, core, amf_service, cu_service, dus):
    if os.getenv("QUALIFY_UE_CONTEXT")!="1":
        yield {}
        return
    if os.getenv("GITHUB_ACTIONS")!="true" or os.getenv("RUNNER_ENVIRONMENT")!="github-hosted":
        raise RuntimeError("Hosted experimental runner only")
    if sh("kubectl","config","current-context").strip()!="kind-"+cluster or sh("kind","get","clusters").splitlines()!=[cluster]:
        raise RuntimeError("Unexpected context")
    pid=sh("docker","inspect","--format","{{.State.Pid}}",cluster+"-control-plane").strip()
    if not pid.isdecimal() or int(pid)<2:
        raise RuntimeError("Invalid node PID")
    node_ns=sh("sudo","-n","stat","-Lc","%i","/proc/"+pid+"/ns/net").strip()
    host_ns=sh("sudo","-n","stat","-Lc","%i","/proc/1/ns/net").strip()
    if not node_ns.isdecimal() or node_ns==host_ns:
        raise RuntimeError("Wrong network namespace")
    proof={}
    with tempfile.TemporaryDirectory(prefix="oai-context-private-") as d:
        path=Path(d)/"context.pcap"
        err=Path(d)/"capture.stderr"
        with path.open("wb") as stream,err.open("wb") as stderr:
            proc=subprocess.Popen(["sudo","-n","timeout","--signal=INT","340s","nsenter","-t",pid,"-n","tcpdump","-i","any","-nn","-U","-s","0","-w","-","sctp port 38412 or sctp port 38472"],stdout=stream,stderr=stderr)
            try:
                deadline=time.monotonic()+10
                while time.monotonic()<deadline and b"listening on" not in err.read_bytes():
                    if proc.poll() is not None:
                        raise RuntimeError("Context capture exited early")
                    time.sleep(.2)
                if b"listening on" not in err.read_bytes():
                    raise RuntimeError("Context capture not ready")
                yield proof
                if proc.poll() is not None:
                    raise RuntimeError("Context capture ended before observation completed")
            finally:
                # The timeout wrapper is finite even if immediate termination is unavailable.
                if proc.poll() is None:
                    try:
                        proc.send_signal(2)
                    except PermissionError:
                        pass
                try:
                    rc=proc.wait(timeout=350)
                except subprocess.TimeoutExpired:
                    raise RuntimeError("Context capture cleanup failed") from None
        if rc not in (0,124,130,-2):
            raise RuntimeError("Context capture failed")
        if not 120<=path.stat().st_size<=16*1024*1024:
            raise RuntimeError("Unexpected context capture size")
        proof.update(qualify(sh,path,cu,core,amf_service,cu_service,dus))
        proof["capture_sha256"]=hashlib.sha256(path.read_bytes()).hexdigest()
