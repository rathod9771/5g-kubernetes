"""Bounded native libzmq transport test inside a separate loopback-only netns.

This sends synthetic IQ-shaped bytes, not RRC/NAS or a real UE waveform.
Never run in the host network namespace. No installation or subscriber input.
"""
import argparse
import ctypes
import hashlib
import json
import os
import re
from pathlib import Path
import resource
import signal
import socket
import struct
import threading
import time


def require_isolation(host_namespace):
    current = os.readlink('/proc/self/ns/net')
    if not re.fullmatch(r'net:\[[1-9][0-9]*\]', host_namespace or '') or current == host_namespace:
        raise ValueError('Separate network namespace required')
    if {name for _, name in socket.if_nameindex()} != {'lo'}:
        raise ValueError('Only isolated loopback is permitted')
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.settimeout(0.5)
            probe.bind(('127.0.0.1', 0))
            probe.sendto(b'isolation-check', probe.getsockname())
            if probe.recv(32) != b'isolation-check':
                raise ValueError('Isolated IPv4 loopback returned unexpected data')
    except OSError as exc:
        raise ValueError('Isolated IPv4 loopback is unavailable') from exc
    return current


def verified_library(path, expected):
    path = Path(path)
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 2 * 1024 * 1024:
        raise ValueError('Unsafe library input')
    if len(expected) != 64 or hashlib.sha256(path.read_bytes()).hexdigest() != expected:
        raise ValueError('Library hash mismatch')
    return str(path.resolve())


def exercise(path, expected, host_namespace):
    namespace = require_isolation(host_namespace)
    lib = ctypes.CDLL(verified_library(path, expected))
    ptr, integer = ctypes.c_void_p, ctypes.c_int
    lib.zmq_ctx_new.restype = ptr
    lib.zmq_socket.argtypes, lib.zmq_socket.restype = [ptr, integer], ptr
    for name in ('zmq_bind', 'zmq_connect'):
        getattr(lib, name).argtypes = [ptr, ctypes.c_char_p]
    for name in ('zmq_send', 'zmq_recv'):
        getattr(lib, name).argtypes = [ptr, ptr, ctypes.c_size_t, integer]
    lib.zmq_setsockopt.argtypes = [ptr, integer, ptr, ctypes.c_size_t]
    lib.zmq_close.argtypes = [ptr]
    lib.zmq_ctx_term.argtypes = [ptr]
    ctx = lib.zmq_ctx_new()
    if not ctx:
        raise RuntimeError('ZeroMQ context unavailable')
    errors, results = [], []

    def check(rc):
        if rc < 0:
            raise RuntimeError('Bounded ZeroMQ operation failed')
        return rc

    def endpoint(kind):
        s = lib.zmq_socket(ctx, kind)
        if not s:
            raise RuntimeError('Socket unavailable')
        try:
            for option, value in ((17, 0), (27, 1000), (28, 1000)):
                v = integer(value)
                check(lib.zmq_setsockopt(s, option, ctypes.byref(v), ctypes.sizeof(v)))
        except BaseException:
            lib.zmq_close(s)
            raise
        return s

    def direction(port, marker):
        ready = threading.Event()
        payload = struct.pack('<ff', marker, -marker) * 64

        def sender():
            s = None
            try:
                s = endpoint(4)  # ZMQ_REP: matches the pinned DU TX channel.
                check(lib.zmq_bind(s, ('tcp://127.0.0.1:' + str(port)).encode()))
                ready.set()
                for _ in range(16):
                    request = ctypes.create_string_buffer(1)
                    if check(lib.zmq_recv(s, request, 1, 0)) != 1:
                        raise RuntimeError('Invalid request')
                    if check(lib.zmq_send(s, ctypes.c_char_p(payload), len(payload), 0)) != len(payload):
                        raise RuntimeError('Incomplete publication')
            except BaseException as exc:
                errors.append(type(exc).__name__)
                ready.set()
            finally:
                if s:
                    lib.zmq_close(s)

        thread = threading.Thread(target=sender, daemon=True)
        thread.start()
        s = None
        try:
            if not ready.wait(2) or errors:
                raise RuntimeError('Sender not ready')
            s = endpoint(3)  # ZMQ_REQ: matches the pinned DU RX channel.
            check(lib.zmq_connect(s, ('tcp://127.0.0.1:' + str(port)).encode()))
            start = time.monotonic_ns()
            for _ in range(16):
                check(lib.zmq_send(s, ctypes.c_char_p(b'\0'), 1, 0))
                buf = ctypes.create_string_buffer(len(payload))
                size = check(lib.zmq_recv(s, buf, len(payload), 0))
                if size != len(payload) or buf.raw != payload:
                    raise RuntimeError('Payload mismatch or truncation')
            results.append({'port': port, 'messages': 16, 'payload_bytes': len(payload),
                            'duration_ns': time.monotonic_ns() - start})
        finally:
            if s:
                lib.zmq_close(s)
            thread.join(2)
            if thread.is_alive():
                raise RuntimeError('Worker failed to terminate')

    try:
        direction(2000, 0.25)
        direction(2001, 0.5)
        if errors:
            raise RuntimeError('Native transport worker failed')
    finally:
        lib.zmq_ctx_term(ctx)
    return {'status': 'PASS', 'scope': 'native ZeroMQ transport only; synthetic payload',
            'namespace': namespace, 'host_namespace': host_namespace,
            'directions': results, 'protocol_validation': 'NOT TESTED',
            'realtime_sample_rate_validation': 'NOT TESTED'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--library', required=True)
    parser.add_argument('--sha256', required=True)
    parser.add_argument('--host-namespace', required=True)
    args = parser.parse_args()
    resource.setrlimit(resource.RLIMIT_CPU, (5, 5))
    resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024, 512 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
    signal.alarm(15)
    print(json.dumps(exercise(args.library, args.sha256, args.host_namespace), indent=2))
    signal.alarm(0)
