"""Disposable tournament lab. Secrets and request bodies never enter telemetry."""
import hmac
import json
import os
import secrets
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path

import psycopg
from psycopg.rows import dict_row
from flask import Flask, abort, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash


def db():
    return psycopg.connect(os.environ['DATABASE_URL'], row_factory=dict_row)


def initialize():
    with db() as conn:
        conn.execute(Path('schema.sql').read_text())
        conn.execute('LOCK TABLE settings IN EXCLUSIVE MODE')
        if conn.execute('SELECT 1 FROM settings').fetchone():
            return
        conn.execute('INSERT INTO settings VALUES (1,%s)', (secrets.token_hex(32),))
        for name, role in [('team-a', 'team'), ('team-b', 'team'), ('author', 'author'), ('organizer', 'organizer')]:
            conn.execute('INSERT INTO users(username,password_hash,role) VALUES (%s,%s,%s)',
                         (name, generate_password_hash(name + '-lab-only'), role))
        conn.execute('INSERT INTO challenges VALUES (1,%s,%s,%s,100)',
                     ('Signal shift', 'Decode OPYBMZU by moving each letter one place backward in the alphabet (A wraps to Z). Submit the uppercase result inside flag{...}.', generate_password_hash('flag{NOXALYT}')))
        conn.execute('INSERT INTO hints VALUES (1,1,%s,NULL,NULL,NULL)',
                     ('The first decoded letter is N. The decoded word is NOXALYT.',))


app = Flask(__name__)
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Lax', MAX_CONTENT_LENGTH=16384)
if __name__ != '__main__':
    with db() as conn:
        app.secret_key = conn.execute('SELECT secret FROM settings WHERE id=1').fetchone()['secret']


def audit(kind, **fields):
    event = dict(timestamp=datetime.now(timezone.utc).isoformat(), request_id=request.headers.get('X-Request-ID'),
                 service='web-app', event_type=kind, actor=g.user['username'] if g.user else None, **fields)
    # One O_APPEND write per record, shared safely by Gunicorn workers.
    data = (json.dumps(event) + '\n').encode()
    fd = os.open(os.environ['EVIDENCE_FILE'], os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)


@app.before_request
def authenticate():
    g.user = None
    if session.get('uid'):
        with db() as conn:
            g.user = conn.execute('SELECT id,username,role FROM users WHERE id=%s', (session['uid'],)).fetchone()
    session.setdefault('csrf', secrets.token_hex(32))
    if request.method == 'POST' and not hmac.compare_digest(session['csrf'].encode(), request.form.get('csrf', '').encode()):
        abort(400)


@app.after_request
def headers(response):
    response.headers['Cache-Control'] = 'no-store'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['Content-Security-Policy'] = "default-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'"
    return response


def role(required=None):
    def decorate(fn):
        @wraps(fn)
        def wrapped(*args, **kwargs):
            if not g.user:
                return redirect(url_for('login'))
            if required and g.user['role'] != required:
                audit('permission_denied', action=request.endpoint, outcome='denied')
                abort(403)
            return fn(*args, **kwargs)
        return wrapped
    return decorate


def state(hint, now):
    if hint['published_at']:
        return 'organizer'
    if hint['scheduled_at'] and now >= hint['scheduled_at']:
        return 'scheduled'
    return 'locked'


@app.route('/login', methods=['GET', 'POST'])
def login():
    error = None
    if request.method == 'POST':
        with db() as conn:
            user = conn.execute('SELECT * FROM users WHERE username=%s', (request.form.get('username', ''),)).fetchone()
        if user and check_password_hash(user['password_hash'], request.form.get('password', '')):
            session.clear()
            session.update(uid=user['id'], csrf=secrets.token_hex(32))
            return redirect(url_for('challenge'))
        error = 'Invalid credentials'
    return render_template('login.html', error=error)


@app.post('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))


@app.get('/')
@role()
def challenge():
    with db() as conn:
        challenge = conn.execute('SELECT id,title,description,points FROM challenges WHERE id=1').fetchone()
    return render_template('challenge.html', challenge=challenge)


@app.get('/hint')
@role()
def hint():
    with db() as conn:
        row = conn.execute('SELECT *,clock_timestamp() AS now FROM hints WHERE id=1').fetchone()
    release = state(row, row['now'])
    included = release != 'locked'
    # Do not pass unreleased text to the renderer at all.
    response = render_template('hint.html', body=row['body'] if included else None, release=release)
    audit('hint_view', challenge_id=1, hint_id=1, release_state=release, body_included=included, status=200,
          published_by=row['published_by'], published_at=row['published_at'].isoformat() if row['published_at'] else None)
    return response, 200


@app.post('/hint/edit')
@role('author')
def edit_hint():
    body = request.form.get('body', '').strip()
    try:
        scheduled = datetime.fromisoformat(request.form['scheduled_at'])
        if scheduled.tzinfo is None:
            raise ValueError()
    except (ValueError, KeyError):
        abort(400, 'Supply an ISO UTC timestamp with timezone.')
    if not body or len(body) > 2000:
        abort(400)
    with db() as conn:
        row = conn.execute('SELECT * FROM hints WHERE id=1 FOR UPDATE').fetchone()
        now = conn.execute('SELECT clock_timestamp() AS now').fetchone()['now']
        if state(row, now) != 'locked':
            abort(409, 'Hint already released')
        if scheduled <= now:
            abort(400, 'Schedule must be in the future')
        conn.execute('UPDATE hints SET body=%s,scheduled_at=%s WHERE id=1', (body, scheduled))
    audit('hint_scheduled', challenge_id=1, hint_id=1, scheduled_at=scheduled.isoformat())
    return redirect(url_for('hint'))


@app.post('/hint/publish')
@role('organizer')
def publish():
    with db() as conn:
        row = conn.execute('SELECT * FROM hints WHERE id=1 FOR UPDATE').fetchone()
        now = conn.execute('SELECT clock_timestamp() AS now').fetchone()['now']
        release = state(row, now)
        if release == 'locked':
            conn.execute('UPDATE hints SET published_at=%s,published_by=%s WHERE id=1', (now, g.user['id']))
            conn.execute('INSERT INTO publications VALUES (1,%s,%s,%s)', (g.user['id'], now, request.headers.get('X-Request-ID', '')))
    audit('hint_published' if release == 'locked' else 'hint_publish_noop', challenge_id=1, hint_id=1,
          outcome='published' if release == 'locked' else 'already_released',
          published_at=(now if release == 'locked' else row['published_at']).isoformat() if release != 'scheduled' else None)
    return redirect(url_for('hint'))


@app.post('/flag')
@role('team')
def flag():
    with db() as conn:
        challenge = conn.execute('SELECT * FROM challenges WHERE id=1').fetchone()
        correct = check_password_hash(challenge['flag_hash'], request.form.get('flag', ''))
        added = conn.execute('INSERT INTO solves(team_id,challenge_id) VALUES (%s,1) ON CONFLICT DO NOTHING RETURNING team_id', (g.user['id'],)).fetchone() if correct else None
    outcome = 'awarded' if added else 'already_solved' if correct else 'incorrect'
    audit('flag_submission', challenge_id=1, outcome=outcome, points_awarded=challenge['points'] if added else 0)
    return render_template('result.html', outcome=outcome)


@app.get('/scoreboard')
@role()
def scoreboard():
    with db() as conn:
        teams = conn.execute("SELECT u.username,COALESCE(SUM(c.points),0) AS points FROM users u LEFT JOIN solves s ON s.team_id=u.id LEFT JOIN challenges c ON c.id=s.challenge_id WHERE u.role='team' GROUP BY u.id ORDER BY points DESC,u.username").fetchall()
    return render_template('scoreboard.html', teams=teams)


if __name__ == '__main__':
    initialize()
