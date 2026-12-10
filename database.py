"""SQLite storage: admins, detection results and alert history."""
import sqlite3
from werkzeug.security import generate_password_hash
DB = "netvision.db"

def conn():
    c = sqlite3.connect(DB); c.row_factory = sqlite3.Row; return c

def init_db():
    with conn() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS admins(id INTEGER PRIMARY KEY, username TEXT UNIQUE, password_hash TEXT);
        CREATE TABLE IF NOT EXISTS results(id INTEGER PRIMARY KEY, run_id TEXT, source_ip TEXT, destination_ip TEXT,
          protocol TEXT, duration REAL, packets INTEGER, bytes INTEGER, connections INTEGER, score REAL, prediction TEXT, severity TEXT);
        CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY, run_id TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP,
          source_ip TEXT, destination_ip TEXT, protocol TEXT, severity TEXT, score REAL, status TEXT DEFAULT 'Simulated - unverified');
        """)
        if not c.execute("SELECT 1 FROM admins").fetchone():
            c.execute("INSERT INTO admins(username,password_hash) VALUES(?,?)", ("admin", generate_password_hash("admin123")))

def save_run(run_id, df):
    with conn() as c:
        c.executemany("INSERT INTO results(run_id,source_ip,destination_ip,protocol,duration,packets,bytes,connections,score,prediction,severity) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            [(run_id, r.Source_IP, r.Destination_IP, r.Protocol, float(r.Duration), int(r.Packets), int(r.Bytes), int(r.Connections), float(r.Score), r.Prediction, r.Severity) for r in df.itertuples()])
        a = df[df.Prediction == "Anomaly"]
        c.executemany("INSERT INTO alerts(run_id,source_ip,destination_ip,protocol,severity,score) VALUES(?,?,?,?,?,?)",
            [(run_id, r.Source_IP, r.Destination_IP, r.Protocol, r.Severity, float(r.Score)) for r in a.itertuples()])
