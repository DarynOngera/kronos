#!/usr/bin/env python3

import argparse
import hashlib
import json
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
REGISTRY = ROOT / "registry" / "sources.json"
MANIFEST = ROOT / "metadata" / "manifest.jsonl"
MAX_SIZE = 1024 * 1024 * 1024

def load_sources():
    return json.loads(REGISTRY.read_text())

def collect(source_id, source):
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    destination = ROOT / "raw" / source["category"] / timestamp
    destination.mkdir(parents=True, exist_ok=True)

    output = destination / source["filename"]
    temporary = output.with_suffix(output.suffix + ".part")

    request = urllib.request.Request(
        source["url"],
        headers={"User-Agent": "KRONOS-Archive/0.1"}
    )

    digest = hashlib.sha256()
    total = 0

    print(f"\n[{source_id}] {source['name']}")
    print(f"Source: {source['url']}")

    try:
        with urllib.request.urlopen(request, timeout=90) as response:
            with temporary.open("wb") as file:
                while True:
                    chunk = response.read(1024 * 1024)
                    if not chunk:
                        break

                    total += len(chunk)
                    if total > MAX_SIZE:
                        raise ValueError("Download exceeds 1 GB limit")

                    digest.update(chunk)
                    file.write(chunk)

        if total == 0:
            raise ValueError("Empty download")

        temporary.rename(output)

        record = {
            "source_id": source_id,
            "name": source["name"],
            "source_url": source["url"],
            "retrieved_at": datetime.now(timezone.utc).isoformat(),
            "filename": output.name,
            "local_path": str(output.relative_to(ROOT)),
            "format": source["format"],
            "license": source["license"],
            "size_bytes": total,
            "sha256": digest.hexdigest()
        }

        with MANIFEST.open("a") as manifest:
            manifest.write(json.dumps(record) + "\n")

        print(f"Saved: {output}")
        print(f"Size: {total:,} bytes")
        print(f"SHA256: {record['sha256']}")

    except Exception:
        temporary.unlink(missing_ok=True)
        raise

def main():
    parser = argparse.ArgumentParser(description="KRONOS source archive collector")
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--source", help="Source ID to collect")
    parser.add_argument("--all", action="store_true")
    args = parser.parse_args()

    sources = load_sources()

    if args.list:
        for key, value in sources.items():
            print(f"{key}: {value['name']}")
        return

    if args.all:
        selected = sources.items()
    elif args.source:
        if args.source not in sources:
            parser.error(f"Unknown source: {args.source}")
        selected = [(args.source, sources[args.source])]
    else:
        parser.error("Specify --list, --source, or --all")

    failures = []

    for source_id, source in selected:
        try:
            collect(source_id, source)
        except Exception as error:
            failures.append((source_id, str(error)))
            print(f"FAILED: {source_id}: {error}")

    print("\nCollection summary")
    print(f"Successful: {len(list(selected)) - len(failures) if isinstance(selected, list) else 'see output'}")
    print(f"Failed: {len(failures)}")

    for source_id, error in failures:
        print(f"- {source_id}: {error}")

    if failures:
        raise SystemExit(1)

if __name__ == "__main__":
    main()
