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
    try:
        tree = ET.parse(path)
    except ET.ParseError as exc:
        raise ValueError(f"Invalid Nmap XML: {exc}") from exc
    if tree.getroot().tag != "nmaprun":
        raise ValueError("Invalid Nmap XML: root element must be nmaprun")
    observations = []

    for host in tree.findall("host"):
        address = host.find("address")
        ip = address.get("addr") if address is not None else None
        hostnames = [item.get("name") for item in host.findall("./hostnames/hostname")
                     if item.get("name")]

        ports = host.findall(".//port")
        if not ports:
            observations.append({"host": ip, "hostnames": hostnames, "protocol": None,
                                 "port": None, "state": None, "service": None,
                                 "product": None, "version": None, "scripts": []})
        for port in ports:
            state = port.find("state")
            service = port.find("service")
            scripts = [{"id": script.get("id"), "output": script.get("output", "")}
                       for script in port.findall("./script")]

            observations.append({
                "host": ip,
                "hostnames": hostnames,
                "protocol": port.get("protocol"),
                "port": port.get("portid"),
                "state": state.get("state") if state is not None else None,
                "service": service.get("name") if service is not None else None,
                "product": service.get("product") if service is not None else None,
                "version": service.get("version") if service is not None else None,
                "scripts": scripts,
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
