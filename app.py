# app.py
# Python 3.8+
# pip install flask sqlite3

from flask import Flask, request, redirect, url_for, render_template_string, g, abort
import sqlite3
import secrets
import datetime
import os
from functools import wraps

DB_PATH = "tracking.db"
ADMIN_PASSWORD = os.environ.get("TRACK_ADMIN_PW", "changeme")  # đổi khi deploy
APP_HOST = "0.0.0.0"
APP_PORT = 5000

app = Flask(__name__)
app.config['SECRET_KEY'] = secrets.token_urlsafe(16)

# ---------- DB helpers ----------
def get_db():
    db = getattr(g, "_db", None)
    if db is None:
        db = g._db = sqlite3.connect(DB_PATH, detect_types=sqlite3.PARSE_DECLTYPES)
        db.row_factory = sqlite3.Row
    return db

def init_db():
    db = get_db()
    db.executescript("""
    CREATE TABLE IF NOT EXISTS links (
        id TEXT PRIMARY KEY,
        created_at TIMESTAMP,
        note TEXT
    );
    CREATE TABLE IF NOT EXISTS hits (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        link_id TEXT,
        remote_addr TEXT,
        forwarded_for TEXT,
        user_agent TEXT,
        accept_header TEXT,
        referer TEXT,
        path TEXT,
        query TEXT,
        created_at TIMESTAMP
    );
    """)
    db.commit()

@app.teardown_appcontext
def close_db(exc):
    db = getattr(g, "_db", None)
    if db is not None:
        db.close()

# ---------- simple auth for admin pages ----------
def require_admin(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        pw = request.args.get("pw") or request.headers.get("X-Admin-Pw")
        if pw != ADMIN_PASSWORD:
            return abort(401, "Unauthorized - provide ?pw=YOUR_ADMIN_PW")
        return f(*args, **kwargs)
    return decorated

# ---------- endpoints ----------
@app.route("/")
def index():
    return render_template_string("""
    <h2>Tracking Link Generator (Demo - for lab use only)</h2>
    <form action="{{ url_for('create_link') }}" method="post">
      Ghi chú (note): <input name="note" />
      <button type="submit">Tạo link</button>
    </form>
    <p>Xem logs: <a href="{{ url_for('admin_links') }}?pw=PUT_ADMIN_PW">Admin</a> (thay PW)</p>
    """)
    
@app.route("/create_link", methods=["POST"])
def create_link():
    note = request.form.get("note", "")
    link_id = secrets.token_urlsafe(12)
    db = get_db()
    db.execute("INSERT INTO links (id, created_at, note) VALUES (?, ?, ?)",
               (link_id, datetime.datetime.utcnow(), note))
    db.commit()
    track_url = url_for("track", link_id=link_id, _external=True)
    # also a HTML page with link/copy button
    return render_template_string("""
    <p>Link theo dõi đã tạo:</p>
    <input value="{{track_url}}" style="width:80%"/>
    <p>Ghi chú: {{note|e}}</p>
    <p><a href="{{track_url}}" target="_blank">Mở link (simulate hit)</a></p>
    """, track_url=track_url, note=note)

@app.route("/t/<link_id>")
def track(link_id):
    # Ghi log: remote address, x-forwarded-for, user agent, headers, query, path
    db = get_db()
    now = datetime.datetime.utcnow()
    remote = request.remote_addr
    fwd = request.headers.get("X-Forwarded-For")
    ua = request.headers.get("User-Agent")
    accept = request.headers.get("Accept")
    referer = request.headers.get("Referer")
    path = request.path
    query = request.query_string.decode('utf-8', errors='replace')
    db.execute(
        "INSERT INTO hits (link_id, remote_addr, forwarded_for, user_agent, accept_header, referer, path, query, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (link_id, remote, fwd, ua, accept, referer, path, query, now)
    )
    db.commit()

    # For demo: return a small harmless HTML page explaining it's a tracking test.
    # DO NOT auto-redirect to sensitive pages in real testing without consent.
    return render_template_string("""
    <h3>Tracking hit recorded</h3>
    <p>This is a demo tracking URL. If you reached this page, your visit was recorded for lab exercises.</p>
    <p>Link ID: {{link_id}}</p>
    """, link_id=link_id)

# ---------- admin pages ----------
@app.route("/admin/links")
@require_admin
def admin_links():
    db = get_db()
    cur = db.execute("SELECT * FROM links ORDER BY created_at DESC")
    links = cur.fetchall()
    return render_template_string("""
    <h2>Links</h2>
    <table border=1 cellpadding=6>
    <tr><th>ID</th><th>Note</th><th>Created</th><th>View hits</th></tr>
    {% for l in links %}
      <tr>
        <td>{{ l.id }}</td>
        <td>{{ l.note }}</td>
        <td>{{ l.created_at }}</td>
        <td><a href="{{ url_for('admin_hits', link_id=l.id) }}?pw={{pw}}">Hits</a></td>
      </tr>
    {% endfor %}
    </table>
    """, links=links, pw=request.args.get("pw"))

@app.route("/admin/hits/<link_id>")
@require_admin
def admin_hits(link_id):
    db = get_db()
    cur = db.execute("SELECT * FROM hits WHERE link_id=? ORDER BY created_at DESC", (link_id,))
    rows = cur.fetchall()
    return render_template_string("""
    <h2>Hits for {{ link_id }}</h2>
    <table border=1 cellpadding=6>
      <tr><th>Time(UTC)</th><th>Remote IP</th><th>X-Forwarded-For</th><th>User-Agent</th><th>Referer</th><th>Query</th></tr>
      {% for r in rows %}
        <tr>
          <td>{{ r.created_at }}</td>
          <td>{{ r.remote_addr }}</td>
          <td>{{ r.forwarded_for }}</td>
          <td style="max-width:500px;word-break:break-all">{{ r.user_agent }}</td>
          <td style="max-width:200px;word-break:break-all">{{ r.referer }}</td>
          <td>{{ r.query }}</td>
        </tr>
      {% endfor %}
    </table>
    <p><a href="{{ url_for('admin_links') }}?pw={{pw}}">Back</a></p>
    """, link_id=link_id, rows=rows, pw=request.args.get("pw"))

# ---------- utility route to initialize DB (lab only) ----------
@app.route("/init_db")
def route_init_db():
    # protect with admin pw otherwise anyone could re-init (lab use only)
    if request.args.get("pw") != ADMIN_PASSWORD:
        return abort(401, "Unauthorized")
    init_db()
    return "DB initialized"

if __name__ == "__main__":
    # create DB if missing
    if not os.path.exists(DB_PATH):
        with app.app_context():
            init_db()
    app.run(host=APP_HOST, port=APP_PORT, debug=True)
