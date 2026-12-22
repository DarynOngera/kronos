import gzip
import json
import zipfile
from pathlib import Path, PurePosixPath
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parent
RAW = ROOT / "raw"

def latest(category, filename):
    matches = sorted((RAW / category).glob(f"*/{filename}"))
    if not matches:
        raise FileNotFoundError(f"Missing {category}/{filename}")
    return matches[-1]

def validate_gzip_json(path):
    with gzip.open(path, "rt", encoding="utf-8") as f:
        data = json.load(f)

    vulnerabilities = data.get("vulnerabilities", [])
    print(f"  JSON valid; CVE records: {len(vulnerabilities)}")

def validate_zip(path, inspect_xml=False):
    with zipfile.ZipFile(path) as z:
        entries = z.infolist()
        unsafe = [
            e.filename for e in entries
            if PurePosixPath(e.filename).is_absolute()
            or ".." in PurePosixPath(e.filename).parts
        ]

        if unsafe:
            raise ValueError(f"Unsafe archive paths: {unsafe[:5]}")

        print(f"  Entries: {len(entries)}")
        print(f"  Uncompressed size: {sum(e.file_size for e in entries):,} bytes")

        bad = z.testzip()
        if bad:
            raise ValueError(f"CRC failure: {bad}")

        print("  ZIP CRC validation passed")

        if inspect_xml:
            xml_entries = [e for e in entries if e.filename.lower().endswith(".xml")]
            if not xml_entries:
                raise ValueError("No XML file found")

            with z.open(xml_entries[0]) as f:
                ET.parse(f)

            print(f"  XML valid: {xml_entries[0].filename}")

def check(name, function, *args):
    print(f"\n[{name}]")
    try:
        function(*args)
        print("  RESULT: PASS")
        return True
    except Exception as error:
        print(f"  RESULT: FAIL — {error}")
        return False

def main():
    checks = [
        ("NVD Recent", lambda: validate_gzip_json(latest("nvd", "nvd-recent.json.gz"))),
        ("NVD Modified", lambda: validate_gzip_json(latest("nvd", "nvd-modified.json.gz"))),
        ("MITRE CWE", lambda: validate_zip(latest("cwe", "cwe-latest.xml.zip"), True)),
        ("MITRE ATT&CK", lambda: validate_zip(latest("attack", "attack-stix-v20.1.zip"))),
        ("OWASP", lambda: validate_zip(latest("owasp", "owasp-cheatsheets.zip"))),
    ]
    results = [check(name, function) for name, function in checks]
    if not all(results):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
