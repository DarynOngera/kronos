import gzip
import hashlib
import json
import shutil
import stat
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
    entry = {
        "source_archive": str(source.relative_to(ROOT)),
        "derived_file": str(output.relative_to(ROOT)),
        "type": kind,
        "sha256": digest(output),
        "derived_at": datetime.now(timezone.utc).isoformat(),
    }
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

    record(source, destination, "decompressed")
    print(f"  Extracted: {destination.relative_to(ROOT)} ({total:,} bytes)")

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

            record(source, target, "extracted")

    print(f"  Extracted {len(seen)} entries ({total:,} bytes)")

def main():
    STAGING.mkdir(parents=True, exist_ok=True)

    for category, filename, kind in SOURCES:
        source = latest(category, filename)
        snapshot = source.parent.name
        destination = STAGING / category / snapshot

        print(f"\n[{category}/{filename}]")
        print(f"  Source SHA256: {digest(source)}")

        if destination.exists():
            print("  Skipped: staging destination already exists")
            continue

        if kind == "gzip":
            output = destination / filename.removesuffix(".gz")
            extract_gzip(source, output)
        else:
            extract_zip(source, destination)

        print("  PASS")

if __name__ == "__main__":
    main()
