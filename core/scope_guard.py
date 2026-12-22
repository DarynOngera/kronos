import json
import ipaddress
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONFIG = json.loads((ROOT / "config/scope.json").read_text())


def target_authorized(target):
    if CONFIG.get("authorization") != "AUTHORIZED":
        return False

    if target in CONFIG.get("excluded_targets", []):
        return False

    if target in CONFIG.get("targets", []):
        return True

    try:
        address = ipaddress.ip_address(target)

        for network in CONFIG.get("allowed_networks", []):
            if address in ipaddress.ip_network(network, strict=False):
                return True
    except ValueError:
        pass

    return target in CONFIG.get("allowed_domains", [])


def require_authorized_target(target):
    if not target_authorized(target):
        raise PermissionError(
            f"Target is not authorized in config/scope.json: {target}"
        )
