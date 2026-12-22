import json
import sqlite3
from pathlib import Path

BASE = Path(__file__).resolve().parent
SOURCE = BASE / "normalized" / "documents.jsonl"
DB = BASE / "index" / "kronos.db"

DB.parent.mkdir(parents=True, exist_ok=True)

if not SOURCE.exists():
    raise SystemExit(f"Missing corpus: {SOURCE}")

conn = sqlite3.connect(DB)

try:
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")

    with conn:
        conn.executescript("""
            DROP TABLE IF EXISTS identifiers;
            DROP TABLE IF EXISTS documents_fts;
            DROP TABLE IF EXISTS documents;

            CREATE TABLE documents (
                rowid INTEGER PRIMARY KEY,
                doc_id TEXT NOT NULL,
                source TEXT NOT NULL,
                type TEXT NOT NULL,
                title TEXT NOT NULL,
                text TEXT NOT NULL,
                source_file TEXT NOT NULL,
                source_sha256 TEXT NOT NULL,
                record_json TEXT NOT NULL
            );

            CREATE INDEX idx_documents_source ON documents(source);
            CREATE INDEX idx_documents_type ON documents(type);

            CREATE TABLE identifiers (
                identifier TEXT NOT NULL,
                document_rowid INTEGER NOT NULL,
                FOREIGN KEY(document_rowid) REFERENCES documents(rowid)
            );

            CREATE INDEX idx_identifiers_value
            ON identifiers(identifier COLLATE NOCASE);

            CREATE VIRTUAL TABLE documents_fts USING fts5(
                title,
                text,
                content='documents',
                content_rowid='rowid',
                tokenize='unicode61'
            );
        """)

        batch = []
        total = 0

        with SOURCE.open(encoding="utf-8") as f:
            for line in f:
                doc = json.loads(line)

                batch.append((
                    doc["id"],
                    doc["source"],
                    doc["type"],
                    doc.get("title", ""),
                    doc.get("text", ""),
                    doc["source_file"],
                    doc["source_sha256"],
                    json.dumps(doc, ensure_ascii=False),
                ))

                if len(batch) >= 500:
                    conn.executemany("""
                        INSERT INTO documents (
                            doc_id, source, type, title, text,
                            source_file, source_sha256, record_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """, batch)
                    total += len(batch)
                    batch.clear()

        if batch:
            conn.executemany("""
                INSERT INTO documents (
                    doc_id, source, type, title, text,
                    source_file, source_sha256, record_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, batch)
            total += len(batch)

        # Build exact identifier lookup.
        identifier_batch = []

        for rowid, doc_id, record_json in conn.execute(
            "SELECT rowid, doc_id, record_json FROM documents"
        ):
            record = json.loads(record_json)
            values = {doc_id}
            values.update(record.get("external_ids", []))

            for value in values:
                if isinstance(value, str) and value.strip():
                    identifier_batch.append((value.strip(), rowid))

            if len(identifier_batch) >= 2000:
                conn.executemany(
                    "INSERT INTO identifiers VALUES (?, ?)",
                    identifier_batch
                )
                identifier_batch.clear()

        if identifier_batch:
            conn.executemany(
                "INSERT INTO identifiers VALUES (?, ?)",
                identifier_batch
            )

        conn.execute("""
            INSERT INTO documents_fts(documents_fts)
            VALUES ('rebuild')
        """)

    conn.execute("PRAGMA optimize")

    print("Index build successful")
    print("Documents:", total)
    print("Identifiers:", conn.execute(
        "SELECT COUNT(*) FROM identifiers"
    ).fetchone()[0])
    print("Database size:", DB.stat().st_size, "bytes")

finally:
    conn.close()
