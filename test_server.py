from io import BytesIO
from unittest.mock import Mock
import threading
import server as api
import json
import secrets
import unittest
from http.client import HTTPConnection
from server import Handler, ThreadingHTTPServer


class FeedTest(unittest.TestCase):
    def test_local_feed(self):
        with ThreadingHTTPServer(('127.0.0.1', 0), Handler) as server:
            server.feed = Mock()
            record = b'{"host":"lab","type":"login","user":"test","timestamp":"2026-01-01T00:00:00Z"}\n'
            server.feed.open.return_value = BytesIO(record * 10005 + b'{"partial"')
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            self.addCleanup(server.shutdown)
            def get(path, **headers):
                c = HTTPConnection('127.0.0.1', server.server_port, timeout=3)
                c.request('GET',path,headers=headers)
                resp = c.getresponse()
                data = resp.read()
                c.close()
                return resp.status, data
            self.assertEqual(get('/')[0], 200)
            self.assertEqual(get('/feed')[0], 404)
            self.assertEqual(get('/.git/config')[0], 404)
            self.assertEqual(get('/feed', Host='external.invalid')[0], 403)
            self.assertEqual(get('/feed', **{'X-Sentriq':'local'}), (200, record*10000))
            api.token = secrets.token_hex(32)
            def send(value, body=record):
                c = HTTPConnection('127.0.0.1', server.server_port, timeout=3)
                c.request('POST','/api/v1/events',body,{'Authorization':'Bearer '+value})
                response = c.getresponse()
                response.read()
                c.close()
                return response.status
            self.assertEqual(send('wrong'),401)
            self.assertEqual(send(api.token,b'[]'),400)
            self.assertEqual(send(api.token),202)
            self.assertEqual(json.loads(get('/api/v1/events', **{'X-Sentriq':'local'})[1]),[json.loads(record)])
            self.assertEqual(get('/api/v1/windows')[0],404)
            self.assertEqual(get('/api/v1/windows', **{'X-Sentriq':'local','Origin':'https://external.invalid'})[0],403)
            server.shutdown()


if __name__ == '__main__':
    unittest.main()
