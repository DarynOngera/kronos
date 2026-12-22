import json
import ipaddress
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONFIG = json.loads((ROOT / "config/scope.json").read_text())


def target_excluded(target, config=None):
    config = CONFIG if config is None else config
    excluded = config.get("excluded_targets", [])
    if not isinstance(excluded, list):
        return True
    try:
        excluded_networks = [ipaddress.ip_network(item, strict=False)
                             for item in excluded if isinstance(item, str) and "/" in item]
        if any(not isinstance(item, str) for item in excluded):
            return True
    except ValueError:
        return True
    normalized = lambda value: value.strip().rstrip(".").casefold() if isinstance(value, str) else ""
    if any(normalized(target) == normalized(item) for item in excluded):
        return True
    try:
        address = ipaddress.ip_address(target)
    except ValueError:
        return False
    return any(address in network for network in excluded_networks)


def target_authorized(target, config=None):
    if not isinstance(target, str) or not target.strip():
        return False
    target = target.strip()
    config = CONFIG if config is None else config
    if config.get("authorization") != "AUTHORIZED":
        return False

    try:
        address = ipaddress.ip_address(target)
    except ValueError:
        address = None

    if target_excluded(target, config=config):
        return False

    targets = config.get("targets", [])
    networks = config.get("allowed_networks", [])
    if not isinstance(networks, list):
        return False
    try:
        # Malformed allow configuration fails closed instead of authorizing a
        # target based on only a subset of the configured policy.
        parsed_networks = [ipaddress.ip_network(item, strict=False) for item in networks]
    except (ValueError, TypeError):
        return False
    normalized = lambda value: value.strip().rstrip(".").casefold() if isinstance(value, str) else ""
    if isinstance(targets, list) and any(normalized(target) == normalized(item) for item in targets):
        return True
    if address is not None and any(address in network for network in parsed_networks):
        return True

    domains = config.get("allowed_domains", [])
    return (isinstance(domains, list) and
            any(normalized(target) == normalized(item) for item in domains))


def require_authorized_target(target, config=None):
    if not target_authorized(target, config=config):
        raise PermissionError(
            f"Target is not authorized in config/scope.json: {target}"
        )
