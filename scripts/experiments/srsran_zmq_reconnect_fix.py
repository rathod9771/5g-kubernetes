#!/usr/bin/env python3
"""Experimental, operator-armed reset of both simulated RF sockets after UE loss.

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
  // Restore SEND_REQUEST so a failed first send cannot strand the FSM.
  state_fsm.reset_after_disconnect();
  logger.info("ZMQ_RECONNECT_RESET: fresh request socket created.");
  return state_fsm.is_running();
}

"""+anchor)
    anchor='    logger.info("Waiting for {}.", state_fsm.has_pending_response() ? "data" : "request");'
    raw=replace_once(raw,"void radio_zmq_rx_channel::run_async()\n{","""void radio_zmq_rx_channel::run_async()
{
  if (state_fsm.is_running() && std::remove("/tmp/oran-ci-arm-zmq-rx-reset") == 0) {
    reset_request_socket();
  }""")
    return raw

def patch_rx_fsm(raw):
    return replace_once(raw,"  /// Notifies that the stream detected an error it cannot recover from.", """  void reset_after_disconnect()
  {
    std::unique_lock<std::mutex> lock(mutex);
    if (is_running_unprotected()) {
      state = states::SEND_REQUEST;
      timer.start();
    }
  }

  /// Notifies that the stream detected an error it cannot recover from.""")

def patch_tx_header(raw):
    return replace_once(raw,"  void* sock = nullptr;", """  void* sock = nullptr;
  void* recovery_context = nullptr;
  std::string recovery_address;
  unsigned recovery_trx_timeout_ms = 0;
  unsigned recovery_linger_timeout_ms = 0;
  bool reset_reply_socket();""")

def patch_tx_fsm(raw):
    return replace_once(raw,"  /// Notifies that the stream detected an error it cannot recover from.", """  void reset_after_disconnect()
  {
    std::unique_lock<std::mutex> lock(mutex);
    if (is_running_unprotected()) {
      state = states::WAIT_REQUEST;
      timer.start();
    }
  }

  /// Notifies that the stream detected an error it cannot recover from.""")

def patch_tx_cpp(raw):
    raw=replace_once(raw,'#include "radio_zmq_tx_channel.h"','#include "radio_zmq_tx_channel.h"\n#include <cstdio>')
    raw=replace_once(raw,"  // Set log level.", """  recovery_context = zmq_context;
  recovery_address = config.address;
  recovery_trx_timeout_ms = config.trx_timeout_ms;
  recovery_linger_timeout_ms = config.linger_timeout_ms;
  // Set log level.""")
    anchor="void radio_zmq_tx_channel::run_async()"
    raw=replace_once(raw,anchor,"""bool radio_zmq_tx_channel::reset_reply_socket()
{
  const int zero = 0;
  if (zmq_setsockopt(sock, ZMQ_LINGER, &zero, sizeof(zero)) == -1 ||
      zmq_unbind(sock, recovery_address.c_str()) == -1 || zmq_close(sock) == -1) {
    logger.error("ZMQ_TX_RESET_FAILED: close.");
    state_fsm.on_error();
    return false;
  }
  sock = zmq_socket(recovery_context, socket_type);
  if (sock == nullptr) {
    logger.error("ZMQ_TX_RESET_FAILED: create.");
    state_fsm.on_error();
    return false;
  }
  if (recovery_trx_timeout_ms) {
    const int timeout = recovery_trx_timeout_ms;
    const int linger = recovery_linger_timeout_ms;
    if (zmq_setsockopt(sock, ZMQ_RCVTIMEO, &timeout, sizeof(timeout)) == -1 ||
        zmq_setsockopt(sock, ZMQ_SNDTIMEO, &timeout, sizeof(timeout)) == -1 ||
        zmq_setsockopt(sock, ZMQ_LINGER, &linger, sizeof(linger)) == -1) {
      logger.error("ZMQ_TX_RESET_FAILED: options.");
      state_fsm.on_error();
      return false;
    }
  }
  bool bound = false;
  for (unsigned attempt = 0; attempt != 3; ++attempt) {
    if (zmq_bind(sock, recovery_address.c_str()) == 0) {
      bound = true;
      break;
    }
    if (zmq_errno() != EADDRINUSE) break;
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
  }
  if (!bound) {
    logger.error("ZMQ_TX_RESET_FAILED: bind.");
    state_fsm.on_error();
    return false;
  }
  state_fsm.reset_after_disconnect();
  logger.info("ZMQ_TX_RESET: fresh reply socket created.");
  return state_fsm.is_running();
}

"""+anchor)
    return replace_once(raw,"void radio_zmq_tx_channel::run_async()\n{","""void radio_zmq_tx_channel::run_async()
{
  if (state_fsm.is_running() && std::remove("/tmp/oran-ci-arm-zmq-tx-reset") == 0) {
    reset_reply_socket();
  }""")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("source",type=Path)
    a=p.parse_args()
    for name,fn in (("radio_zmq_rx_channel.h",patch_header),("radio_zmq_rx_channel.cpp",patch_cpp),
                    ("radio_zmq_rx_channel_fsm.h",patch_rx_fsm),("radio_zmq_tx_channel.h",patch_tx_header),
                    ("radio_zmq_tx_channel.cpp",patch_tx_cpp),("radio_zmq_tx_channel_fsm.h",patch_tx_fsm)):
        f=a.source/"lib/radio/zmq"/name
        raw=f.read_text()
        updated=fn(raw)
        f.write_text(updated)
        print(name+" before="+hashlib.sha256(raw.encode()).hexdigest())
        print(name+" after="+hashlib.sha256(updated.encode()).hexdigest())
if __name__=="__main__":
    main()
