import gzip
import hashlib
import json
import os
import shutil
import stat
import tempfile
import zipfile
from pathlib import Path, PurePosixPath
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parent
RAW = ROOT / "raw"
STAGING = ROOT / "staging"
MANIFEST = ROOT / "metadata" / "derived-manifest.jsonl"

MAX_TOTAL = 4 * 1024**3
MAX_ENTRY = 1024**3

SOURCES = [
    ("nvd", "nvd-recent.json.gz", "gzip"),
    ("nvd", "nvd-modified.json.gz", "gzip"),
    ("cwe", "cwe-latest.xml.zip", "zip"),
    ("attack", "attack-stix-v20.1.zip", "zip"),
    ("owasp", "owasp-cheatsheets.zip", "zip"),
]

def latest(category, filename):
    matches = sorted((RAW / category).glob(f"*/{filename}"))
    if not matches:
        raise FileNotFoundError(f"Missing {category}/{filename}")
    return matches[-1]

def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

def record(source, output, kind):
    MANIFEST.parent.mkdir(parents=True, exist_ok=True)
    entry = {
        "source_archive": str(source.relative_to(ROOT)),
        "derived_file": str(output.relative_to(ROOT)),
        "type": kind,
        "sha256": digest(output),
        "derived_at": datetime.now(timezone.utc).isoformat(),
    }
    if MANIFEST.exists():
        for line in MANIFEST.read_text(encoding="utf-8").splitlines():
            try:
                existing = json.loads(line)
            except json.JSONDecodeError:
                continue
            if (existing.get("source_archive") == entry["source_archive"] and
                    existing.get("derived_file") == entry["derived_file"] and
                    existing.get("sha256") == entry["sha256"]):
                return
    with MANIFEST.open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")

def extract_gzip(source, destination):
    destination.parent.mkdir(parents=True, exist_ok=True)
    total = 0

    with gzip.open(source, "rb") as src, destination.open("wb") as dst:
        while chunk := src.read(1024 * 1024):
            total += len(chunk)
            if total > MAX_ENTRY:
                raise ValueError("Decompressed file exceeds size limit")
            dst.write(chunk)

    print(f"  Extracted gzip payload ({total:,} bytes)")
    return [destination]

def safe_zip_path(name):
    if "\\" in name or "\x00" in name:
        raise ValueError(f"Invalid archive path: {name!r}")

    path = PurePosixPath(name)

    if path.is_absolute() or ".." in path.parts:
        raise ValueError(f"Unsafe archive path: {name}")

    if not path.parts or ":" in path.parts[0]:
        raise ValueError(f"Invalid archive path: {name}")

    return path

def extract_zip(source, destination):
    destination.mkdir(parents=True, exist_ok=True)
    total = 0
    seen = set()

    with zipfile.ZipFile(source) as archive:
        for item in archive.infolist():
            relative = safe_zip_path(item.filename)
            target = destination.joinpath(*relative.parts)

            if relative in seen:
                raise ValueError(f"Duplicate archive path: {item.filename}")
            seen.add(relative)

            mode = item.external_attr >> 16
            if stat.S_ISLNK(mode):
                raise ValueError(f"Symlink rejected: {item.filename}")

            if item.flag_bits & 0x1:
                raise ValueError(f"Encrypted entry rejected: {item.filename}")

            if item.file_size > MAX_ENTRY:
                raise ValueError(f"Entry too large: {item.filename}")

            if item.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue

            total += item.file_size
            if total > MAX_TOTAL:
                raise ValueError("Archive exceeds total extraction limit")

            target.parent.mkdir(parents=True, exist_ok=True)

            written = 0
            with archive.open(item) as src, target.open("xb") as dst:
                while chunk := src.read(1024 * 1024):
                    written += len(chunk)
                    if written > MAX_ENTRY:
                        raise ValueError(f"Entry exceeded size limit: {item.filename}")
                    dst.write(chunk)

            if written != item.file_size:
                raise ValueError(f"Size mismatch: {item.filename}")

    return [destination.joinpath(*relative.parts) for relative in seen
            if not destination.joinpath(*relative.parts).is_dir()]

    print(f"  Extracted {len(seen)} entries ({total:,} bytes)")

def main():
    STAGING.mkdir(parents=True, exist_ok=True)

    for category, filename, kind in SOURCES:
        source = latest(category, filename)
        snapshot = source.parent.name
        destination = STAGING / category / snapshot

        print(f"\n[{category}/{filename}]")
        print(f"  Source SHA256: {digest(source)}")

        marker = destination / ".kronos-complete.json"
        if marker.is_file():
            try:
                complete = json.loads(marker.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                complete = {}
            if complete.get("source_sha256") == digest(source):
                print("  Skipped: completed staging destination already exists")
                continue

        destination.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix=f".{snapshot}.", dir=destination.parent) as temp_name:
            temporary_root = Path(temp_name)
            payload = temporary_root / "payload"
            if kind == "gzip":
                output = payload / filename.removesuffix(".gz")
                outputs = extract_gzip(source, output)
            else:
                outputs = extract_zip(source, payload)

            backup = temporary_root / "previous"
            if destination.exists():
                destination.rename(backup)
            try:
                payload.rename(destination)
            except Exception:
                if backup.exists() and not destination.exists():
                    backup.rename(destination)
                raise
            if backup.exists():
                shutil.rmtree(backup)

        final_outputs = [destination / path.relative_to(payload) for path in outputs]
        for output in final_outputs:
            record(source, output, "decompressed" if kind == "gzip" else "extracted")
        marker_tmp = destination / ".kronos-complete.json.tmp"
        marker_tmp.write_text(json.dumps({"source_sha256": digest(source), "kind": kind}) + "\n",
                              encoding="utf-8")
        os.replace(marker_tmp, destination / ".kronos-complete.json")
        print("  PASS")

if __name__ == "__main__":
    main()
