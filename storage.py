import json, sqlite3, os
from pathlib import Path
DB = Path(os.environ.get("SIEM_DATA_DIR", str(Path.home()/".siem-usecase-copilot")))/"workspace.sqlite3"
def connect(path=DB):
    path=Path(path); path.parent.mkdir(parents=True,exist_ok=True)
    db=sqlite3.connect(path)
    db.execute("CREATE TABLE IF NOT EXISTS profiles (name TEXT PRIMARY KEY, payload TEXT NOT NULL)")
    db.execute("CREATE TABLE IF NOT EXISTS cases (id INTEGER PRIMARY KEY, title TEXT NOT NULL, payload TEXT NOT NULL, created TEXT DEFAULT CURRENT_TIMESTAMP)")
    return db
def save_profile(name,payload,path=DB):
    if not name.strip(): raise ValueError("Profile name required.")
    with connect(path) as db:
        db.execute("INSERT INTO profiles VALUES (?,?) ON CONFLICT(name) DO UPDATE SET payload=excluded.payload",(name,json.dumps(payload)))
def profiles(path=DB):
    with connect(path) as db:
        return {n:json.loads(p) for n,p in db.execute("SELECT name,payload FROM profiles ORDER BY name")}
def save_case(title,payload,path=DB):
    with connect(path) as db:
        db.execute("INSERT INTO cases(title,payload) VALUES (?,?)",(title,json.dumps(payload)))
def cases(path=DB):
    with connect(path) as db:
        return [(i,t,json.loads(p),d) for i,t,p,d in db.execute("SELECT id,title,payload,created FROM cases ORDER BY id DESC")]
def delete_profile(name,path=DB):
    with connect(path) as db: db.execute("DELETE FROM profiles WHERE name=?",(name,))
def delete_case(i,path=DB):
    with connect(path) as db: db.execute("DELETE FROM cases WHERE id=?",(i,))
