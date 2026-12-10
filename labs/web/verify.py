"""HTTP integration checks. Run only against a fresh disposable lab database."""
import concurrent.futures
import http.cookiejar
import json
import os
from pathlib import Path
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

BASE = os.environ.get('WEB_BASE', 'http://127.0.0.1:8080')
HINT = 'The first decoded letter is N. The decoded word is NOXALYT.'


class Browser:
    def __init__(self, username):
        self.http = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        self.get('/login')
        self.post('/login', username=username, password=username + '-lab-only')

    def send(self, path, data=None):
        req = urllib.request.Request(BASE + path, data=data, headers={'X-Request-ID': 'client-forged-id'})
        try:
            response = self.http.open(req)
        except urllib.error.HTTPError as error:
            response = error
        body = response.read().decode()
        tokens = re.findall(r'name="csrf" value="([^"]+)"', body)
        if tokens:
            self.csrf = tokens[0]
        return response.status, body, response.headers['X-Request-ID']

    def get(self, path):
        return self.send(path)

    def post(self, path, **fields):
        return self.send(path, urllib.parse.urlencode({'csrf': self.csrf, **fields}).encode())


team = Browser('team-a')
if '--restart' in sys.argv:
    assert '<td>team-a</td><td>100</td>' in team.get('/scoreboard')[1]
    assert HINT in team.get('/hint')[1]
    print('Restart: score and publication persisted')
    sys.exit()

status, body, rid = team.get('/hint')
assert status == 200 and HINT not in body and 'locked' in body
assert rid != 'client-forged-id' and re.fullmatch('[0-9a-f]{32}', rid)
assert team.post('/hint/publish')[0] == 403
assert team.post('/hint/edit', body='Unauthorized', scheduled_at='2099-01-01T00:00:00Z')[0] == 403
assert 'locked' in team.get('/hint')[1]
assert team.post('/flag', csrf='bad', flag='anything')[0] == 400

if '--scheduled' in sys.argv:
    author = Browser('author')
    when = datetime.now(timezone.utc) + timedelta(seconds=3)
    assert author.post('/hint/edit', body=HINT, scheduled_at=when.isoformat())[0] == 200
    assert 'locked' in team.get('/hint')[1]
    time.sleep(4)
    status, body, scheduled_rid = team.get('/hint')
    assert status == 200 and HINT in body and 'scheduled' in body
    assert author.post('/hint/edit', body='Changed', scheduled_at='2099-01-01T00:00:00Z')[0] == 409
    print(json.dumps({'scheduled_request_id': scheduled_rid, 'initial_locked_request_id': rid}))
    sys.exit()

organizer = Browser('organizer')
assert organizer.post('/hint/publish')[0] == 200
assert organizer.post('/hint/publish')[0] == 200
status, body, released_rid = team.get('/hint')
assert status == 200 and HINT in body and 'organizer' in body
assert 'incorrect' in team.post('/flag', flag='wrong')[1]
# Separate cookie jars emulate simultaneous sessions for the same team.
a, b = Browser('team-a'), Browser('team-a')
with concurrent.futures.ThreadPoolExecutor(2) as pool:
    responses = list(pool.map(lambda browser: browser.post('/flag', flag='flag{NOXALYT}')[1], [a, b]))
assert sum('Submission: awarded' in body for body in responses) == 1
assert sum('Submission: already_solved' in body for body in responses) == 1
assert 'already_solved' in team.post('/flag', flag='flag{NOXALYT}')[1]
assert '<td>team-a</td><td>100</td>' in team.get('/scoreboard')[1]
assert organizer.post('/flag', flag='flag{NOXALYT}')[0] == 403
run = Path('labs/web/.last-run').read_text().strip()
time.sleep(.2)
records = {}
for source in ['application', 'nginx']:
    path = Path(run) / (source + '.jsonl')
    records[source] = [json.loads(line) for line in path.read_text().splitlines()]
locked = next(e for e in records['application'] if e['request_id'] == rid)
assert locked['release_state'] == 'locked' and locked['body_included'] is False
assert any(e['request_id'] == rid and e['status'] == 200 for e in records['nginx'])
assert sum(e['event_type'] == 'hint_published' for e in records['application']) == 1
publication = next(e for e in records['application'] if e['event_type'] == 'hint_published')
assert publication['actor'] == 'organizer' and publication['published_at']
raw = '\n'.join((Path(run) / (s + '.jsonl')).read_text() for s in records)
for secret in [HINT, 'flag{NOXALYT}', 'team-a-lab-only', 'organizer-lab-only']:
    assert secret not in raw
print(json.dumps({'locked_request_id': rid, 'released_request_id': released_rid, 'publication': publication}))
