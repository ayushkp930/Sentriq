"""Loopback-only static console with an optional bounded NDJSON snapshot."""
import argparse
import json
import mimetypes
import os
import secrets
import threading
from collections import deque
from monitor import windows, background
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent
STATIC = {'index.html', 'style.css', 'engine.js', 'app.js', 'console.js', 'integrations.js','telemetry.js'}
inbox = deque()
guard = threading.Lock()
token = os.environ.get('SENTRIQ_TOKEN','')


def snapshot(path):
    with path.open('rb') as stream:
        size = stream.seek(0, 2)
        start = max(0, size - 9500000)
        stream.seek(start)
        if start:
            stream.readline(9500000)
        lines = stream.read(9500000).splitlines(keepends=True)
    if lines and not lines[-1].endswith(b'\n'):
        lines.pop()
    return b''.join(lines[-10000:])


class Handler(BaseHTTPRequestHandler):
    def allowed(self):
        return (self.headers.get('Host') == f'127.0.0.1:{self.server.server_port}'
                and self.headers.get('Origin') in (None, f'http://127.0.0.1:{self.server.server_port}'))

    def do_POST(self):
        if not self.allowed() or self.path != '/api/v1/events':
            return self.send_error(403)
        if len(token)<32 or not secrets.compare_digest(self.headers.get('Authorization','').encode(), ('Bearer '+token).encode()):
            return self.send_error(401)
        try:
            self.connection.settimeout(5)
            size = int(self.headers.get('Content-Length',0))
            if not 0 < size <= 500000:
                return self.send_error(413)
            payload = json.loads(self.rfile.read(size), parse_constant=lambda _: None)
            rows = payload if isinstance(payload,list) else [payload]
            if not 1 <= len(rows) <= 500 or not all(isinstance(r,dict) and r for r in rows):
                return self.send_error(400)
            batch = [json.dumps(r,allow_nan=False).encode() for r in rows]
            if sum(map(len,batch))>2000000:
                return self.send_error(413)
        except (ValueError, OSError, RecursionError):
            return self.send_error(400)
        with guard:
            inbox.extend(batch)
            total = sum(map(len,inbox))
            while len(inbox)>10000 or total>9000000:
                total -= len(inbox.popleft())
        self.send_response(202)
        self.end_headers()

    def do_GET(self):
        if not self.allowed():
            return self.send_error(403)
        route = urlsplit(self.path).path[1:] or 'index.html'
        if route in STATIC:
            data = (ROOT / route).read_bytes()
            mime = mimetypes.guess_type(route)[0]
        elif route.startswith('api/v1/') and self.headers.get('X-Sentriq') == 'local':
            mime = 'application/json'
            if route == 'api/v1/windows':
                data = json.dumps(windows()).encode()
            elif route == 'api/v1/status':
                data = json.dumps(dict(api=len(token)>=32, queued=len(inbox),feed=bool(self.server.feed),windows=os.name=='nt',background=getattr(self.server,'background',False))).encode()
            elif route == 'api/v1/events':
                with guard:
                    data = b'[' + b','.join(inbox) + b']'
            else:
                return self.send_error(404)
        elif route == 'feed' and self.headers.get('X-Sentriq') == 'local':
            if not self.server.feed:
                return self.send_error(404)
            try:
                data = snapshot(self.server.feed)
            except OSError:
                return self.send_error(503)
            mime = 'application/x-ndjson'
        else:
            return self.send_error(404)
        self.send_response(200)
        self.send_header('Content-Type', mime + '; charset=utf-8')
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Cross-Origin-Resource-Policy', 'same-origin')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.end_headers()
        self.wfile.write(data)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--feed', type=Path)
    parser.add_argument('--monitor', action='store_true', help='Collect Windows metadata while the server is running')
    parser.add_argument('--port', type=int, default=8787)
    args = parser.parse_args()
    if args.feed and not args.feed.is_file():
        parser.error('Expected an NDJSON file')
    server = ThreadingHTTPServer(('127.0.0.1', args.port), Handler)
    server.feed = args.feed
    server.background = args.monitor
    if args.monitor:
        threading.Thread(target=background, daemon=True).start()
    print(f'http://127.0.0.1:{server.server_port}', flush=True)
    server.serve_forever()
