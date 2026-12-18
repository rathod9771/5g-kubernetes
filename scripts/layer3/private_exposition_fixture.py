"""Disposable HTTP exposition endpoint with an explicit empty-body fault."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from scripts.layer3.isolated_radio_transport import require_isolation


def serve():
    require_isolation(os.environ['L3_HOST_NETNS'])
    mode_path = Path(os.environ['RUNTIME_DIRECTORY']) / 'exposition-mode'

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            mode = mode_path.read_text().strip()
            if self.path != '/metrics' or mode not in ('healthy', 'empty'):
                self.send_error(503)
                return
            body = b'' if mode == 'empty' else b'# TYPE experimental_fixture_gauge gauge\nexperimental_fixture_gauge 1\n'
            self.send_response(200)
            self.send_header('Content-Type', 'text/plain; version=0.0.4')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            pass

    with HTTPServer(('127.0.0.5', 9090), Handler) as server:
        server.serve_forever()


if __name__ == '__main__':
    serve()
