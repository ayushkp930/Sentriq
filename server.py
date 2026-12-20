"""Loopback-only static console with an optional bounded NDJSON snapshot."""
import argparse
import json
import mimetypes
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent
STATIC = {'index.html', 'style.css', 'engine.js', 'app.js', 'console.js'}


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
    def do_GET(self):
        if self.headers.get('Host') != f'127.0.0.1:{self.server.server_port}':
            return self.send_error(403)
        route = urlsplit(self.path).path[1:] or 'index.html'
        if route in STATIC:
            data = (ROOT / route).read_bytes()
            mime = mimetypes.guess_type(route)[0]
        elif route == 'feed' and self.headers.get('X-Kavach') == 'local':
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
    parser.add_argument('--port', type=int, default=8787)
    args = parser.parse_args()
    if args.feed and not args.feed.is_file():
        parser.error('Expected an NDJSON file')
    server = ThreadingHTTPServer(('127.0.0.1', args.port), Handler)
    server.feed = args.feed
    print(f'http://127.0.0.1:{server.server_port}', flush=True)
    server.serve_forever()
