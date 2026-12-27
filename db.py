import os
import sqlite3

DB_PATH = os.getenv("DATABASE_PATH") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "command_center.db")


LAN_COLUMN_MIGRATIONS = [
    "ALTER TABLE known_devices ADD COLUMN vendor TEXT",
    "ALTER TABLE known_devices ADD COLUMN status TEXT DEFAULT 'online'",
    "ALTER TABLE known_devices ADD COLUMN open_ports TEXT",
    "ALTER TABLE known_devices ADD COLUMN rtt_ms REAL",
    "ALTER TABLE known_devices ADD COLUMN rtt_history TEXT",
    "ALTER TABLE known_devices ADD COLUMN services TEXT",
    "ALTER TABLE known_devices ADD COLUMN upnp TEXT",
    "ALTER TABLE known_devices ADD COLUMN ipv6 TEXT",
    "ALTER TABLE known_devices ADD COLUMN last_change TEXT",
]


def get_db():
    db = sqlite3.connect(DB_PATH, timeout=30)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA busy_timeout=30000")
    return db


def init_db():
    db = get_db()
    db.executescript("""
        CREATE TABLE IF NOT EXISTS activity_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            action TEXT NOT NULL,
            target TEXT,
            result TEXT,
            details TEXT
        );

        CREATE TABLE IF NOT EXISTS known_devices (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT NOT NULL,
            mac TEXT,
            hostname TEXT,
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            notes TEXT,
            UNIQUE(ip, mac)
        );

        CREATE TABLE IF NOT EXISTS ip_reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            threat_score INTEGER DEFAULT 0,
            country TEXT,
            asn TEXT,
            raw_data TEXT
        );

        CREATE TABLE IF NOT EXISTS cases (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            status TEXT DEFAULT 'open',
            created TEXT NOT NULL,
            updated TEXT NOT NULL,
            summary TEXT
        );

        CREATE TABLE IF NOT EXISTS case_entries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id INTEGER NOT NULL,
            timestamp TEXT NOT NULL,
            entry_type TEXT NOT NULL,
            content TEXT NOT NULL,
            FOREIGN KEY (case_id) REFERENCES cases(id)
        );
    """)
    db.commit()
    try:
        db.execute("ALTER TABLE ip_reports ADD COLUMN classification TEXT")
        db.commit()
    except sqlite3.OperationalError:
        pass  # column already exists
    db.executescript("""
        CREATE TABLE IF NOT EXISTS lan_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, event TEXT NOT NULL,
            severity TEXT NOT NULL, ip TEXT, mac TEXT, detail TEXT);
        CREATE TABLE IF NOT EXISTS lan_baselines (
            id INTEGER PRIMARY KEY AUTOINCREMENT, created TEXT NOT NULL, name TEXT NOT NULL,
            snapshot TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS oui_cache (
            prefix TEXT PRIMARY KEY, vendor TEXT NOT NULL, fetched TEXT NOT NULL);
    """)
    db.executescript("""
        CREATE TABLE IF NOT EXISTS audits (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            scope_ref TEXT DEFAULT '',
            created TEXT NOT NULL,
            notes TEXT DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            seq INTEGER NOT NULL UNIQUE,
            incident_no TEXT NOT NULL UNIQUE,
            audit_id INTEGER NOT NULL,
            created TEXT NOT NULL,
            title TEXT NOT NULL,
            severity TEXT DEFAULT 'info',
            status TEXT DEFAULT 'open',
            target_ip TEXT DEFAULT '',
            description TEXT DEFAULT '',
            osint_snapshot TEXT DEFAULT '',
            osint_taken TEXT DEFAULT ''
        );
    """)
    for ddl in LAN_COLUMN_MIGRATIONS:
        try:
            db.execute(ddl)
        except sqlite3.OperationalError:
            pass  # column already exists
    db.commit()
    db.close()


init_db()
