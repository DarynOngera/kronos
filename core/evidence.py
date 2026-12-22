import hashlib
import json
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
INBOX = ROOT / "evidence/inbox"


def sha256(path):
    digest = hashlib.sha256()

    with open(path, "rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)

    return digest.hexdigest()


def parse_nmap(path):
    tree = ET.parse(path)
    observations = []

    for host in tree.findall("host"):
        address = host.find("address")
        ip = address.get("addr") if address is not None else None

        for port in host.findall(".//port"):
            state = port.find("state")
            service = port.find("service")

            observations.append({
                "host": ip,
                "protocol": port.get("protocol"),
                "port": port.get("portid"),
                "state": state.get("state") if state is not None else None,
                "service": service.get("name") if service is not None else None,
                "product": service.get("product") if service is not None else None,
                "version": service.get("version") if service is not None else None
            })

    return observations


def ingest(path):
    path = Path(path).resolve()

    if not path.is_file():
        raise FileNotFoundError(path)

    digest = sha256(path)
    suffix = path.suffix.lower()

    if suffix == ".xml":
        data = {
            "format": "nmap_xml",
            "observations": parse_nmap(path)
        }
    elif suffix == ".json":
        data = {
            "format": "json",
            "observations": json.loads(path.read_text())
        }
    else:
        data = {
            "format": "text",
            "observations": path.read_text(errors="replace")
        }

    artifact = {
        "source": path.name,
        "sha256": digest,
        "data": data
    }

    output = INBOX / f"{digest}.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(artifact, indent=2))

    return output, artifact
