#!/usr/bin/env python3
"""Experimental, operator-armed reset of a simulated RF REQ socket after UE loss.

Do not change startup socket framing or retry during ordinary radio operation.
"""
import argparse
import hashlib
from pathlib import Path

def replace_once(raw,old,new):
    if raw.count(old)!=1:
        raise RuntimeError("Pinned source anchor changed: "+old[:80])
    return raw.replace(old,new,1)

def patch_header(raw):
    return replace_once(raw,"  void* sock = nullptr;", """  void* sock = nullptr;
  // Experimental supervised RFsim recovery only.
  void* recovery_context = nullptr;
  std::string recovery_address;
  unsigned recovery_trx_timeout_ms = 0;
  unsigned recovery_linger_timeout_ms = 0;
  bool reset_request_socket();""")

def patch_cpp(raw):
    raw=replace_once(raw,'#include "srsran/srsvec/zero.h"','#include "srsran/srsvec/zero.h"\n#include <cstdio>')
    raw=replace_once(raw,"  // Set log level.", """  recovery_context = zmq_context;
  recovery_address = config.address;
  recovery_trx_timeout_ms = config.trx_timeout_ms;
  recovery_linger_timeout_ms = config.linger_timeout_ms;
  // Set log level.""")
    anchor="void radio_zmq_rx_channel::run_async()"
    raw=replace_once(raw,anchor,"""bool radio_zmq_rx_channel::reset_request_socket()
{
  // Run only on the existing radio async executor, never race socket I/O.
  const int zero = 0;
  if (zmq_setsockopt(sock, ZMQ_LINGER, &zero, sizeof(zero)) == -1 || zmq_close(sock) == -1) {
    logger.error("ZMQ_RECONNECT_RESET_FAILED: close.");
    state_fsm.on_error();
    return false;
  }
  sock = zmq_socket(recovery_context, socket_type);
  if (sock == nullptr) {
    logger.error("ZMQ_RECONNECT_RESET_FAILED: create.");
    state_fsm.on_error();
    return false;
  }
  if (recovery_trx_timeout_ms) {
    const int timeout = recovery_trx_timeout_ms;
    const int linger = recovery_linger_timeout_ms;
    if (zmq_setsockopt(sock, ZMQ_RCVTIMEO, &timeout, sizeof(timeout)) == -1 ||
        zmq_setsockopt(sock, ZMQ_SNDTIMEO, &timeout, sizeof(timeout)) == -1 ||
        zmq_setsockopt(sock, ZMQ_LINGER, &linger, sizeof(linger)) == -1) {
      logger.error("ZMQ_RECONNECT_RESET_FAILED: options.");
      state_fsm.on_error();
      return false;
    }
  }
  if (zmq_connect(sock, recovery_address.c_str()) == -1) {
    logger.error("ZMQ_RECONNECT_RESET_FAILED: connect.");
    state_fsm.on_error();
    return false;
  }
  // Original REQ/REP wire framing; no RELAXED or CORRELATE options.
  // The existing FSM already expects a reply.
  send_request();
  logger.info("ZMQ_RECONNECT_RESET: fresh request socket created.");
  return state_fsm.is_running();
}

"""+anchor)
    anchor='    logger.info("Waiting for {}.", state_fsm.has_pending_response() ? "data" : "request");'
    raw=replace_once(raw,anchor,anchor+"""
    // The disposable supervisor creates this one-shot marker only after
    // a verified initial session and termination of the old UE.
    if (state_fsm.has_pending_response() && state_fsm.is_running() &&
        std::remove("/tmp/oran-ci-arm-zmq-reset") == 0) {
      reset_request_socket();
    }""")
    return raw

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("source",type=Path)
    a=p.parse_args()
    for name,fn in (("radio_zmq_rx_channel.h",patch_header),("radio_zmq_rx_channel.cpp",patch_cpp)):
        f=a.source/"lib/radio/zmq"/name
        raw=f.read_text()
        updated=fn(raw)
        f.write_text(updated)
        print(name+" before="+hashlib.sha256(raw.encode()).hexdigest())
        print(name+" after="+hashlib.sha256(updated.encode()).hexdigest())
if __name__=="__main__":
    main()
