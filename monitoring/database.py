"""Beheert de SQLite-database en opgeslagen systeemmetingen."""
import os
import sqlite3
from pathlib import Path

DB_FILE = Path(os.environ.get("MONITOR_DB_FILE", "/data/monitoring.db"))


def get_db():
    """Opent een SQLite-verbinding met dictionary-achtige rijen."""
    DB_FILE.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DB_FILE, timeout=15)
    connection.row_factory = sqlite3.Row
    return connection


def init_db():
    """Maakt de tabellen en indexen aan als deze nog niet bestaan."""
    with get_db() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS measurements (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            hostname TEXT NOT NULL, os TEXT NOT NULL, cpu_percent REAL,
            cpu_count INTEGER, memory_percent REAL, memory_total_mb REAL,
            memory_used_mb REAL, disk_percent REAL, disk_total_gb REAL,
            disk_used_gb REAL, disk_free_gb REAL, network_sent_mb REAL,
            network_received_mb REAL, process_count INTEGER, uptime TEXT,
            timestamp TEXT NOT NULL, received_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_measurements_host_time ON measurements(hostname, timestamp DESC);
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'viewer',
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS used_nonces (
            nonce TEXT PRIMARY KEY,
            created_at INTEGER NOT NULL
        );
        """)


def add_measurement(data, received_at):
    """Slaat een gevalideerde agentmeting op."""
    fields = (
        "hostname", "os", "cpu_percent", "cpu_count", "memory_percent", "memory_total_mb",
        "memory_used_mb", "disk_percent", "disk_total_gb", "disk_used_gb", "disk_free_gb",
        "network_sent_mb", "network_received_mb", "process_count", "uptime", "timestamp"
    )
    with get_db() as db:
        db.execute(
            f"INSERT INTO measurements ({','.join(fields)},received_at) VALUES ({','.join('?' for _ in range(len(fields) + 1))})",
            tuple(data.get(field) for field in fields) + (received_at,)
        )


def get_agent_measurements():
    """Geeft per host de tien nieuwste metingen en het totaal terug."""
    with get_db() as db:
        hosts = db.execute("SELECT DISTINCT hostname FROM measurements ORDER BY hostname").fetchall()
        agents = []
        for host in hosts:
            rows = db.execute(
                "SELECT * FROM measurements WHERE hostname=? ORDER BY id DESC LIMIT 10", (host[0],)
            ).fetchall()
            agents.append({"hostname": host[0], "measurements": [dict(row) for row in rows]})
        total = db.execute("SELECT COUNT(*) FROM measurements").fetchone()[0]
    return agents, total


def register_nonce(nonce, timestamp):
    """Registreert een nonce eenmalig om hergebruik van requests te blokkeren."""
    with get_db() as db:
        db.execute("DELETE FROM used_nonces WHERE created_at < ?", (timestamp - 600,))
        try:
            db.execute("INSERT INTO used_nonces(nonce,created_at) VALUES(?,?)", (nonce, timestamp))
            return True
        except sqlite3.IntegrityError:
            return False


def get_chart_measurements(hostname, limit=60):
    """Geeft de nieuwste meetpunten voor grafieken chronologisch terug."""
    with get_db() as db:
        rows = db.execute(
            "SELECT timestamp,cpu_percent,memory_percent,disk_percent FROM measurements WHERE hostname=? ORDER BY id DESC LIMIT ?",
            (hostname, limit)
        ).fetchall()
    return [dict(row) for row in reversed(rows)]
