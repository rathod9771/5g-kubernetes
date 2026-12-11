#!/usr/bin/env python3
"""Experimental REQ retry for disconnected simulated RF peer; not a production RF patch."""
import argparse
import hashlib
from pathlib import Path

def patch(raw):
    anchor = "  // Bind socket.\n  logger.info(\"Connecting to address {}.\", config.address);"
    if raw.count(anchor)!=1:
        raise RuntimeError("Pinned srsRAN ZMQ socket anchor changed")
    # RELAXED lets REQ send again after the previous peer disappeared.
    # CORRELATE prevents a late reply from the superseded request from being accepted.
    opts = """  const int enabled = 1;
  if (zmq_setsockopt(sock, ZMQ_REQ_RELAXED, &enabled, sizeof(enabled)) == -1 ||
      zmq_setsockopt(sock, ZMQ_REQ_CORRELATE, &enabled, sizeof(enabled)) == -1) {
    logger.error("Failed to enable correlated ZMQ REQ retries. {}.", zmq_strerror(zmq_errno()));
    return;
  }

"""
    raw=raw.replace(anchor,opts+anchor,1)
    anchor='    logger.info("Waiting for {}.", state_fsm.has_pending_response() ? "data" : "request");'
    if raw.count(anchor)!=1:
        raise RuntimeError("Pinned srsRAN ZMQ timer anchor changed")
    # The existing timer is 1 s. Retry at most once per expiry while
    # waiting for a reply; never generate artificial IQ samples.
    raw=raw.replace(anchor,anchor+"""
    if (state_fsm.has_pending_response() && state_fsm.is_running()) {
      logger.info("ZMQ_RECONNECT_RETRY: retrying unanswered correlated request.");
      send_request();
    }""",1)
    return raw

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("source",type=Path)
    a=p.parse_args()
    f=a.source/"lib/radio/zmq/radio_zmq_rx_channel.cpp"
    raw=f.read_text()
    updated=patch(raw)
    f.write_text(updated)
    print("ZMQ reconnect source before="+hashlib.sha256(raw.encode()).hexdigest())
    print("ZMQ reconnect source after="+hashlib.sha256(updated.encode()).hexdigest())

if __name__=="__main__":
    main()
