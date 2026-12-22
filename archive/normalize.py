import hashlib
import json
import re
import xml.etree.ElementTree as ET
from collections import Counter
from html.parser import HTMLParser
from pathlib import Path

BASE = Path(__file__).resolve().parent
STAGING = BASE / "staging"
OUTPUT = BASE / "normalized"
OUTPUT.mkdir(parents=True, exist_ok=True)

DEST = OUTPUT / "documents.jsonl"
STATS = OUTPUT / "stats.json"

def sha256(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

def clean(value):
    if not value:
        return ""
    return re.sub(r"\s+", " ", str(value)).strip()

def local(tag):
    return tag.rsplit("}", 1)[-1]

def element_text(element):
    return clean(" ".join(element.itertext()))

def source_info(path):
    return {
        "source_file": str(path.relative_to(BASE)),
        "source_sha256": sha256(path),
    }

def emit(writer, stats, record):
    writer.write(json.dumps(record, ensure_ascii=False) + "\n")
    stats[record["source"]] += 1

# NVD: merge recent and modified feeds, retaining latest CVE record.
def parse_nvd(writer, stats):
    records = {}

    for path in sorted((STAGING / "nvd").glob("*/*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))

        for item in data.get("vulnerabilities", []):
            cve = item.get("cve", {})
            identifier = cve.get("id")
            if not identifier:
                continue

            previous = records.get(identifier)
            if previous is None or cve.get("lastModified", "") > previous[0].get("lastModified", ""):
                records[identifier] = (cve, path)

    for identifier, (cve, path) in sorted(records.items()):
        descriptions = cve.get("descriptions", [])
        description = next(
            (x.get("value", "") for x in descriptions if x.get("lang") == "en"),
            descriptions[0].get("value", "") if descriptions else "",
        )

        weaknesses = []
        for item in cve.get("weaknesses", []):
            for entry in item.get("description", []):
                value = entry.get("value")
                if value:
                    weaknesses.append(value)

        references = [
            x.get("url")
            for x in cve.get("references", [])
            if x.get("url")
        ]

        record = {
            "id": identifier,
            "type": "vulnerability",
            "source": "nvd",
            "title": identifier,
            "text": clean(description),
            "published": cve.get("published"),
            "last_modified": cve.get("lastModified"),
            "status": cve.get("vulnStatus"),
            "weaknesses": sorted(set(weaknesses)),
            "references": references,
            **source_info(path),
        }
        emit(writer, stats, record)

# CWE: normalize weaknesses, categories and views.
def parse_cwe(writer, stats):
    paths = sorted((STAGING / "cwe").glob("*/*.xml"))
    if not paths:
        raise FileNotFoundError("CWE XML not found")

    path = paths[-1]
    tree = ET.parse(path)
    root = tree.getroot()
    metadata = source_info(path)

    for element in root.iter():
        kind = local(element.tag)

        if kind not in ("Weakness", "Category", "View"):
            continue

        identifier = element.get("ID")
        name = element.get("Name")

        if not identifier or not name:
            continue

        description = ""
        extra = []

        for child in element:
            child_kind = local(child.tag)

            if child_kind in ("Description", "Summary"):
                description = element_text(child)
            elif child_kind in (
                "Extended_Description",
                "ExtendedDescription",
                "Likelihood_Of_Exploit",
                "Common_Consequences",
                "Potential_Mitigations",
                "Detection_Methods",
                "Applicable_Platforms",
                "Related_Weaknesses",
            ):
                text = element_text(child)
                if text:
                    extra.append(f"{child_kind}: {text}")

        record = {
            "id": f"CWE-{identifier}",
            "type": kind.lower(),
            "source": "cwe",
            "title": name,
            "text": clean(" ".join([description, *extra])),
            "abstraction": element.get("Abstraction"),
            "status": element.get("Status"),
            **metadata,
        }
        emit(writer, stats, record)

# ATT&CK: canonical STIX bundles only.
def parse_attack(writer, stats):
    root = next((STAGING / "attack").glob("*/attack-stix-data-20.1"))

    domains = (
        "enterprise-attack",
        "mobile-attack",
        "ics-attack",
    )

    for domain in domains:
        path = root / domain / f"{domain}.json"
        if not path.exists():
            print(f"  Skipping missing domain: {domain}")
            continue

        bundle = json.loads(path.read_text(encoding="utf-8"))

        for obj in bundle.get("objects", []):
            kind = obj.get("type", "unknown")
            identifier = obj.get("id")

            if not identifier:
                continue

            external_ids = []
            for ref in obj.get("external_references", []):
                if ref.get("external_id"):
                    external_ids.append(ref["external_id"])

            phases = [
                phase.get("phase_name")
                for phase in obj.get("kill_chain_phases", [])
                if phase.get("phase_name")
            ]

            relationships = []
            if kind == "relationship":
                relationships = [
                    obj.get("relationship_type"),
                    obj.get("source_ref"),
                    obj.get("target_ref"),
                ]

            text_parts = [
                obj.get("description", ""),
                obj.get("x_mitre_detection", ""),
                obj.get("x_mitre_platforms", []),
                obj.get("aliases", []),
            ]

            if kind == "relationship":
                text_parts.extend(relationships)

            record = {
                "id": identifier,
                "type": f"attack-{kind}",
                "source": "mitre-attack",
                "domain": domain,
                "title": obj.get("name") or identifier,
                "text": clean(" ".join(
                    str(x) for x in text_parts if x
                )),
                "external_ids": external_ids,
                "tactics": phases,
                "revoked": bool(obj.get("revoked", False)),
                "deprecated": bool(obj.get("x_mitre_deprecated", False)),
                "created": obj.get("created"),
                "modified": obj.get("modified"),
                "relationship": relationships if kind == "relationship" else None,
                **source_info(path),
            }
            emit(writer, stats, record)

# OWASP: extract readable content while ignoring scripts and navigation.
class TextExtractor(HTMLParser):
    SKIP = {"script", "style", "nav", "footer", "header", "noscript"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.skip_depth = 0
        self.parts = []
        self.title = []
        self.in_title = False

    def handle_starttag(self, tag, attrs):
        if tag in self.SKIP:
            self.skip_depth += 1
        if tag == "title":
            self.in_title = True
        if tag in ("p", "h1", "h2", "h3", "h4", "li", "pre", "td", "th"):
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag in self.SKIP and self.skip_depth:
            self.skip_depth -= 1
        if tag == "title":
            self.in_title = False
        if tag in ("p", "h1", "h2", "h3", "h4", "li", "pre", "td", "th"):
            self.parts.append("\n")

    def handle_data(self, data):
        if self.skip_depth:
            return
        if self.in_title:
            self.title.append(data)
        self.parts.append(data)

def parse_owasp(writer, stats):
    paths = sorted((STAGING / "owasp").glob("*/site/cheatsheets/*.html"))

    for path in paths:
        parser = TextExtractor()
        parser.feed(path.read_text(encoding="utf-8", errors="replace"))

        title = clean(" ".join(parser.title))
        content = clean(" ".join(parser.parts))

        if not content:
            continue

        record = {
            "id": path.stem,
            "type": "cheatsheet",
            "source": "owasp",
            "title": title or path.stem.replace("_", " "),
            "text": content,
            **source_info(path),
        }
        emit(writer, stats, record)

def main():
    stats = Counter()

    # Rebuild output deterministically; original archives and staging remain untouched.
    with DEST.open("w", encoding="utf-8") as writer:
        print("Normalizing NVD...")
        parse_nvd(writer, stats)

        print("Normalizing CWE...")
        parse_cwe(writer, stats)

        print("Normalizing MITRE ATT&CK...")
        parse_attack(writer, stats)

        print("Normalizing OWASP...")
        parse_owasp(writer, stats)

    summary = {
        "total_documents": sum(stats.values()),
        "by_source": dict(stats),
        "output": str(DEST.relative_to(BASE)),
    }

    STATS.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    print("\n===== NORMALIZATION SUMMARY =====")
    print(json.dumps(summary, indent=2))
    print(f"\nOutput size: {DEST.stat().st_size:,} bytes")

if __name__ == "__main__":
    main()
