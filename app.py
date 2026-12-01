import html, json, os, re, sqlite3
from functools import wraps
from urllib.parse import urlparse
from urllib.request import Request, urlopen

from flask import (Flask, Response, flash, g, redirect, render_template,
                   request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__, static_folder="public", static_url_path="")
app.secret_key = os.environ.get("SECRET_KEY", "dev-only-key")
DB = "/tmp/linkvault.db" if os.environ.get("VERCEL") else "linkvault.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS collections(
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, name TEXT NOT NULL, color TEXT DEFAULT '#ff5a1f');
CREATE TABLE IF NOT EXISTS links(
  id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, collection_id INTEGER,
  url TEXT NOT NULL, title TEXT, note TEXT DEFAULT '', tags TEXT DEFAULT '',
  pinned INTEGER DEFAULT 0, created TEXT DEFAULT CURRENT_TIMESTAMP);
"""


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_):
    conn = g.pop("db", None)
    if conn:
        conn.close()


def init():
    with sqlite3.connect(DB) as conn:
        conn.executescript(SCHEMA)


init()


def login_required(f):
    @wraps(f)
    def wrapper(*a, **kw):
        if "uid" not in session:
            return redirect(url_for("login"))
        return f(*a, **kw)
    return wrapper


@app.template_filter("domain")
def domain(url):
    return urlparse(url).netloc.removeprefix("www.")


def fetch_title(url):
    """Пытается достать <title> страницы. Если не вышло — вернёт пустую строку."""
    try:
        req = Request(url, headers={"User-Agent": "Mozilla/5.0 LinkVault"})
        page = urlopen(req, timeout=4).read(200_000).decode("utf-8", "ignore")
        m = re.search(r"<title[^>]*>(.*?)</title>", page, re.S | re.I)
        return " ".join(html.unescape(m.group(1)).split())[:200] if m else ""
    except Exception:
        return ""


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        u, p = request.form["username"].strip(), request.form["password"]
        if len(u) < 3 or len(p) < 6:
            flash("Логин от 3 символов, пароль от 6.")
        elif db().execute("SELECT 1 FROM users WHERE username=?", (u,)).fetchone():
            flash("Такой логин уже занят.")
        else:
            cur = db().execute("INSERT INTO users(username,password) VALUES(?,?)",
                               (u, generate_password_hash(p)))
            db().commit()
            session["uid"], session["user"] = cur.lastrowid, u
            return redirect(url_for("home"))
    return render_template("auth.html", mode="register")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        row = db().execute("SELECT * FROM users WHERE username=?",
                           (request.form["username"].strip(),)).fetchone()
        if row and check_password_hash(row["password"], request.form["password"]):
            session["uid"], session["user"] = row["id"], row["username"]
            return redirect(url_for("home"))
        flash("Неверный логин или пароль.")
    return render_template("auth.html", mode="login")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/")
@login_required
def home():
    uid = session["uid"]
    q = request.args.get("q", "").strip()
    col, tag, pinned = request.args.get("col", type=int), request.args.get("tag"), request.args.get("pinned")

    sql = ("SELECT l.*, c.name cname, c.color ccolor FROM links l "
           "LEFT JOIN collections c ON c.id=l.collection_id WHERE l.user_id=?")
    args = [uid]
    if q:
        sql += " AND (l.title LIKE ? OR l.url LIKE ? OR l.note LIKE ?)"
        args += [f"%{q}%"] * 3
    if col:
        sql += " AND l.collection_id=?"
        args.append(col)
    if tag:
        sql += " AND ','||l.tags||',' LIKE ?"
        args.append(f"%,{tag},%")
    if pinned:
        sql += " AND l.pinned=1"
    sql += " ORDER BY l.pinned DESC, l.created DESC"

    d = db()
    links = d.execute(sql, args).fetchall()
    cols = d.execute("SELECT c.*, (SELECT COUNT(*) FROM links WHERE collection_id=c.id) n "
                     "FROM collections c WHERE user_id=? ORDER BY name", (uid,)).fetchall()
    tags = {}
    for r in d.execute("SELECT tags FROM links WHERE user_id=?", (uid,)):
        for t in filter(None, r["tags"].split(",")):
            tags[t] = tags.get(t, 0) + 1
    total = d.execute("SELECT COUNT(*) FROM links WHERE user_id=?", (uid,)).fetchone()[0]
    pins = d.execute("SELECT COUNT(*) FROM links WHERE user_id=? AND pinned=1", (uid,)).fetchone()[0]
    return render_template("home.html", links=links, cols=cols, tags=dict(sorted(tags.items())),
                           total=total, pins=pins, q=q, col=col, tag=tag, pinned=pinned)


@app.post("/add")
@login_required
def add():
    url = request.form["url"].strip()
    if not re.match(r"https?://", url):
        url = "https://" + url
    title = request.form.get("title", "").strip() or fetch_title(url) or domain(url)
    tags = ",".join(sorted({t.strip().lower().lstrip("#")
                            for t in request.form.get("tags", "").split(",") if t.strip()}))
    col = request.form.get("collection_id", type=int)
    if col and not db().execute("SELECT 1 FROM collections WHERE id=? AND user_id=?",
                                (col, session["uid"])).fetchone():
        col = None
    db().execute("INSERT INTO links(user_id,collection_id,url,title,note,tags) VALUES(?,?,?,?,?,?)",
                 (session["uid"], col, url, title, request.form.get("note", "").strip(), tags))
    db().commit()
    flash("Ссылка сохранена.")
    return redirect(url_for("home"))


@app.post("/pin/<int:id>")
@login_required
def pin(id):
    db().execute("UPDATE links SET pinned=1-pinned WHERE id=? AND user_id=?", (id, session["uid"]))
    db().commit()
    return redirect(request.referrer or url_for("home"))


@app.post("/delete/<int:id>")
@login_required
def delete(id):
    db().execute("DELETE FROM links WHERE id=? AND user_id=?", (id, session["uid"]))
    db().commit()
    return redirect(request.referrer or url_for("home"))


@app.post("/collection")
@login_required
def add_collection():
    name = request.form["name"].strip()
    if name:
        db().execute("INSERT INTO collections(user_id,name,color) VALUES(?,?,?)",
                     (session["uid"], name, request.form.get("color", "#ff5a1f")))
        db().commit()
    return redirect(url_for("home"))


@app.post("/collection/<int:id>/delete")
@login_required
def del_collection(id):
    db().execute("UPDATE links SET collection_id=NULL WHERE collection_id=? AND user_id=?", (id, session["uid"]))
    db().execute("DELETE FROM collections WHERE id=? AND user_id=?", (id, session["uid"]))
    db().commit()
    return redirect(url_for("home"))


@app.route("/export")
@login_required
def export():
    rows = db().execute("SELECT url,title,note,tags,pinned,created FROM links WHERE user_id=?",
                        (session["uid"],)).fetchall()
    return Response(json.dumps([dict(r) for r in rows], ensure_ascii=False, indent=2),
                    mimetype="application/json",
                    headers={"Content-Disposition": "attachment; filename=linkvault.json"})


if __name__ == "__main__":
    app.run(debug=True)
