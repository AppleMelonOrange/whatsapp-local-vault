# SPDX-License-Identifier: LicenseRef-MITNC-1.1
# Rights-Reserved: TDM reserved under EU 2019/790 Art. 4(3), subject to LICENSE
"""Canonical SQLite schema (Structural SSOT) for WhatsApp Vault."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from wa_vault.crypto import chmod_private

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS sources (
    source_id TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    source_type TEXT NOT NULL,
    uri TEXT NOT NULL,
    is_encrypted INTEGER NOT NULL DEFAULT 1,
    device_name TEXT,
    device_udid TEXT,
    snapshot_date TEXT,
    backup_fingerprint TEXT,
    account_jid TEXT,
    manifest_plist BLOB,
    ingested_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS watch_paths (
    uri TEXT PRIMARY KEY,
    label TEXT,
    added_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS chats (
    chat_jid TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    chat_type TEXT NOT NULL,
    first_post_ts REAL,
    last_post_ts REAL,
    last_event_ts REAL,
    message_count INTEGER NOT NULL DEFAULT 0,
    post_count INTEGER NOT NULL DEFAULT 0,
    media_count INTEGER NOT NULL DEFAULT 0,
    media_bytes INTEGER NOT NULL DEFAULT 0,
    extracted_media_count INTEGER NOT NULL DEFAULT 0,
    extracted_media_bytes INTEGER NOT NULL DEFAULT 0,
    created_ts REAL,
    creator_jid TEXT,
    owner_jid TEXT,
    avatar_rel_path TEXT,
    avatar_sha256 TEXT
);

CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    chat_jid TEXT NOT NULL,
    stanza_id TEXT NOT NULL,
    sent_ts REAL,
    is_from_me INTEGER NOT NULL DEFAULT 0,
    sender_jid TEXT,
    sender_name TEXT,
    msg_type INTEGER NOT NULL DEFAULT 0,
    group_event_type INTEGER NOT NULL DEFAULT 0,
    text TEXT,
    caption TEXT,
    quoted_stanza_id TEXT,
    quoted_sender_jid TEXT,
    quoted_preview TEXT,
    link_title TEXT,
    link_summary TEXT,
    media_rel_path TEXT,
    media_sha256 TEXT,
    media_mime TEXT,
    media_filename TEXT,
    media_duration_s INTEGER,
    media_size INTEGER,
    is_starred INTEGER NOT NULL DEFAULT 0,
    source_id TEXT,
    extra_json TEXT,
    UNIQUE(chat_jid, stanza_id)
);

CREATE INDEX IF NOT EXISTS idx_messages_chat_ts
    ON messages (chat_jid, sent_ts, id);

CREATE INDEX IF NOT EXISTS idx_messages_chat_stanza
    ON messages (chat_jid, stanza_id);

CREATE INDEX IF NOT EXISTS idx_messages_media_pending
    ON messages (chat_jid, media_rel_path)
    WHERE media_sha256 IS NULL AND media_rel_path IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_messages_chat_id
    ON messages (chat_jid, id);

CREATE INDEX IF NOT EXISTS idx_messages_media_vaulted
    ON messages (chat_jid, media_rel_path)
    WHERE media_sha256 IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_messages_chat_starred
    ON messages (chat_jid, sent_ts DESC)
    WHERE is_starred = 1;

CREATE INDEX IF NOT EXISTS idx_messages_chat_type
    ON messages (chat_jid, msg_type, sent_ts DESC);

CREATE INDEX IF NOT EXISTS idx_messages_source_rel
    ON messages (source_id, media_rel_path)
    WHERE media_rel_path IS NOT NULL;

CREATE VIRTUAL TABLE IF NOT EXISTS messages_fts USING fts5(
    text,
    caption,
    quoted_preview,
    media_filename,
    content='messages',
    content_rowid='id'
);

CREATE TRIGGER IF NOT EXISTS messages_ai AFTER INSERT ON messages BEGIN
    INSERT INTO messages_fts(rowid, text, caption, quoted_preview, media_filename)
    VALUES (new.id, new.text, new.caption, new.quoted_preview, new.media_filename);
END;

CREATE TRIGGER IF NOT EXISTS messages_ad AFTER DELETE ON messages BEGIN
    INSERT INTO messages_fts(messages_fts, rowid, text, caption, quoted_preview, media_filename)
    VALUES ('delete', old.id, old.text, old.caption, old.quoted_preview, old.media_filename);
END;

CREATE TRIGGER IF NOT EXISTS messages_au AFTER UPDATE ON messages BEGIN
    INSERT INTO messages_fts(messages_fts, rowid, text, caption, quoted_preview, media_filename)
    VALUES ('delete', old.id, old.text, old.caption, old.quoted_preview, old.media_filename);
    INSERT INTO messages_fts(rowid, text, caption, quoted_preview, media_filename)
    VALUES (new.id, new.text, new.caption, new.quoted_preview, new.media_filename);
END;

CREATE TABLE IF NOT EXISTS media_blobs (
    sha256 TEXT PRIMARY KEY,
    ext TEXT NOT NULL,
    mime TEXT NOT NULL,
    size INTEGER NOT NULL,
    rel_disk_path TEXT NOT NULL,
    source_id TEXT
);

CREATE TABLE IF NOT EXISTS contacts (
    jid TEXT PRIMARY KEY,
    display_name TEXT,
    push_name TEXT,
    phone_number TEXT,
    about_text TEXT,
    avatar_rel_path TEXT,
    avatar_sha256 TEXT
);

CREATE TABLE IF NOT EXISTS group_members (
    chat_jid TEXT NOT NULL,
    member_jid TEXT NOT NULL,
    display_name TEXT,
    member_tag TEXT,
    is_admin INTEGER NOT NULL DEFAULT 0,
    is_active INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (chat_jid, member_jid)
);

CREATE INDEX IF NOT EXISTS idx_group_members_member
    ON group_members (member_jid);

CREATE TABLE IF NOT EXISTS lid_mappings (
    lid_jid TEXT PRIMARY KEY,
    canonical_jid TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS backup_file_index (
    source_id TEXT NOT NULL,
    domain TEXT NOT NULL,
    relative_path TEXT NOT NULL,
    file_id TEXT NOT NULL,
    size INTEGER NOT NULL,
    file_blob BLOB NOT NULL,
    PRIMARY KEY (source_id, domain, relative_path)
);
"""


def init_vault_db(vault_dir: Path) -> Path:
    """Create private vault directories and initialize vault.sqlite."""
    vault_dir.mkdir(parents=True, exist_ok=True)
    media_dir = vault_dir / "media"
    cache_dir = vault_dir / "media_cache"
    media_dir.mkdir(parents=True, exist_ok=True)
    cache_dir.mkdir(parents=True, exist_ok=True)
    chmod_private(vault_dir, is_dir=True)
    chmod_private(media_dir, is_dir=True)
    chmod_private(cache_dir, is_dir=True)

    db_path = vault_dir / "vault.sqlite"
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.executescript(SCHEMA_SQL)
        source_cols = {r[1] for r in conn.execute("PRAGMA table_info(sources)").fetchall()}
        for col, ctype in (
            ("account_jid", "TEXT"),
            ("device_udid", "TEXT"),
            ("backup_fingerprint", "TEXT"),
        ):
            if col not in source_cols:
                conn.execute(f"ALTER TABLE sources ADD COLUMN {col} {ctype}")
        msg_cols = {r[1] for r in conn.execute("PRAGMA table_info(messages)").fetchall()}
        if "extra_json" not in msg_cols:
            conn.execute("ALTER TABLE messages ADD COLUMN extra_json TEXT")
        chat_cols = {r[1] for r in conn.execute("PRAGMA table_info(chats)").fetchall()}
        for legacy_col in ("deleted_on_phone", "policy", "archived_through_ts"):
            if legacy_col in chat_cols:
                try:
                    conn.execute(f"ALTER TABLE chats DROP COLUMN {legacy_col}")
                except sqlite3.OperationalError:
                    pass
        for col, ctype in (
            ("created_ts", "REAL"),
            ("creator_jid", "TEXT"),
            ("owner_jid", "TEXT"),
            ("avatar_rel_path", "TEXT"),
            ("avatar_sha256", "TEXT"),
        ):
            if col not in chat_cols:
                conn.execute(f"ALTER TABLE chats ADD COLUMN {col} {ctype}")
        contact_cols = {r[1] for r in conn.execute("PRAGMA table_info(contacts)").fetchall()}
        for col, ctype in (
            ("about_text", "TEXT"),
            ("avatar_rel_path", "TEXT"),
            ("avatar_sha256", "TEXT"),
        ):
            if col not in contact_cols:
                conn.execute(f"ALTER TABLE contacts ADD COLUMN {col} {ctype}")
        gm_cols = {r[1] for r in conn.execute("PRAGMA table_info(group_members)").fetchall()}
        if "member_tag" not in gm_cols:
            conn.execute("ALTER TABLE group_members ADD COLUMN member_tag TEXT")
        conn.commit()
    finally:
        conn.close()
    chmod_private(db_path)
    return db_path


def connect_vault(vault_dir: Path, readonly: bool = False) -> sqlite3.Connection:
    """Open vault.sqlite with row_factory=sqlite3.Row."""
    db_path = vault_dir / "vault.sqlite"
    if readonly:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=30.0)
    else:
        conn = sqlite3.connect(str(db_path), timeout=30.0)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
    conn.row_factory = sqlite3.Row
    return conn
