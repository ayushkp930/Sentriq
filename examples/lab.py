"""Start an isolated Sentriq file or API exercise using synthetic records."""
import argparse
from contextlib import ExitStack
import datetime as dt
import json
from pathlib import Path
import secrets
import sys
import tempfile
import threading
from http.client import HTTPConnection

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import server


def exercise(mode, port, check):
    rows = json.loads(Path(__file__).with_name("signins.json").read_text())
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    for i, row in enumerate(rows):
        row['timestamp'] = (now - dt.timedelta(minutes=3-i)).isoformat()
    with ExitStack() as stack:
        with server.ThreadingHTTPServer(('127.0.0.1', port), server.Handler) as http:
            http.feed = None
            server.token = ''
            if mode == 'file':
                with tempfile.NamedTemporaryFile(suffix='.ndjson',delete=False) as sample:
                    http.feed = Path(sample.name)
                    stack.callback(http.feed.unlink, missing_ok=True)
                    sample.write(b''.join(json.dumps(x).encode()+b'\n' for x in rows))
            else:
                server.token = secrets.token_urlsafe(32)
            thread = threading.Thread(target=http.serve_forever, daemon=True)
            thread.start()
            conn = HTTPConnection('127.0.0.1', http.server_port, timeout=5)
            try:
                if mode == 'api':
                    conn.request('POST', '/api/v1/events', json.dumps(rows), {
                        'Authorization': 'Bearer '+server.token, 'Content-Type': 'application/json'})
                    reply = conn.getresponse()
                    reply.read()
                    if reply.status != 202:
                        raise RuntimeError(f'Expected 202, received {reply.status}')
                    print('HTTP 202. Synthetic records queued.', flush=True)
                conn.request('GET', '/feed' if mode=='file' else '/api/v1/events',
                             headers={'X-Sentriq':'local'})
                response = conn.getresponse()
                raw = response.read()
                actual = [json.loads(x) for x in raw.splitlines()] if mode=='file' else json.loads(raw)
                if actual != rows:
                    raise RuntimeError('Unexpected records')
                target = 'Monitor File feed' if mode == 'file' else 'Monitor API inbox'
                print(f'Four synthetic records verified. Open http://127.0.0.1:{http.server_port}/', flush=True)
                if not check:
                    print(f'Choose Integrations, then {target}. Press Ctrl+C here to stop.', flush=True)
                    while thread.is_alive():
                        thread.join(0.5)
            except KeyboardInterrupt:
                pass
            finally:
                conn.close()
                http.shutdown()
                thread.join()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['api', 'file'])
    parser.add_argument('--port', type=int, default=8790)
    parser.add_argument('--check', action='store_true', help='Verify delivery on a temporary port and exit')
    args = parser.parse_args()
    exercise(args.mode, 0 if args.check else args.port, args.check)
