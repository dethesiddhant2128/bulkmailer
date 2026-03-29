import os
import sqlite3
from flask import g

DATABASE_URL = os.getenv("DATABASE_URL")
USE_PG = bool(DATABASE_URL)

if USE_PG:
    import psycopg2
    import psycopg2.extras


def get_db():
    if 'db' not in g:
        if USE_PG:
            # Fix Render's postgres:// -> postgresql://
            url = DATABASE_URL
            if url.startswith("postgres://"):
                url = url.replace("postgres://", "postgresql://", 1)
            g.db = psycopg2.connect(url, cursor_factory=psycopg2.extras.RealDictCursor)
            g.db.autocommit = False
        else:
            g.db = sqlite3.connect("database.db")
            g.db.row_factory = sqlite3.Row
    return g.db


def close_db(error=None):
    db = g.pop('db', None)
    if db is not None:
        db.close()


def init_db():
    """Create all tables if they don't exist."""
    if USE_PG:
        url = DATABASE_URL
        if url.startswith("postgres://"):
            url = url.replace("postgres://", "postgresql://", 1)
        conn = psycopg2.connect(url, cursor_factory=psycopg2.extras.RealDictCursor)
        conn.autocommit = True
        cur = conn.cursor()

        cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id         SERIAL PRIMARY KEY,
            username   TEXT UNIQUE,
            email      TEXT UNIQUE,
            password   TEXT,
            is_verified INTEGER DEFAULT 0
        )""")

        cur.execute("""
        CREATE TABLE IF NOT EXISTS otp_store (
            id         SERIAL PRIMARY KEY,
            email      TEXT UNIQUE,
            otp        TEXT,
            username   TEXT,
            password   TEXT,
            expires_at TEXT
        )""")

        cur.execute("""
        CREATE TABLE IF NOT EXISTS email_logs (
            id        SERIAL PRIMARY KEY,
            email     TEXT,
            subject   TEXT,
            status    TEXT,
            sent_at   TEXT,
            sent_by   TEXT,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )""")

        cur.execute("""
        CREATE TABLE IF NOT EXISTS bounced_emails (
            id         SERIAL PRIMARY KEY,
            email      TEXT UNIQUE,
            reason     TEXT,
            bounced_at TEXT
        )""")

        cur.execute("""
        CREATE TABLE IF NOT EXISTS email_templates (
            id         SERIAL PRIMARY KEY,
            owner      TEXT,
            name       TEXT,
            subject    TEXT,
            body       TEXT,
            created_at TEXT
        )""")

        cur.close()
        conn.close()

    else:
        # SQLite fallback for local dev
        conn = sqlite3.connect("database.db")
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()

        cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE, email TEXT UNIQUE,
            password TEXT, is_verified INTEGER DEFAULT 0
        )""")

        cur.execute("""
        CREATE TABLE IF NOT EXISTS otp_store (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE, otp TEXT,
            username TEXT, password TEXT, expires_at TEXT
        )""")

        cur.execute("""
        CREATE TABLE IF NOT EXISTS email_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT, subject TEXT, status TEXT,
            sent_at TEXT, sent_by TEXT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
        )""")

        cur.execute("""
        CREATE TABLE IF NOT EXISTS bounced_emails (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE, reason TEXT, bounced_at TEXT
        )""")

        cur.execute("""
        CREATE TABLE IF NOT EXISTS email_templates (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            owner TEXT, name TEXT, subject TEXT,
            body TEXT, created_at TEXT
        )""")

        conn.commit()
        conn.close()