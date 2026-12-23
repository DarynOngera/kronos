"""Independent assessment and execution authorization service."""

import json
import ipaddress
import socket
from pathlib import Path
from urllib.parse import urlsplit

from core.scope_guard import target_authorized, target_excluded


class PolicyDenied(PermissionError):
    pass


class PolicyEngine:
    def __init__(self, config_path=None, *, approval_manager=None, resolver=None):
        path = Path(config_path or Path(__file__).resolve().parents[1] / "config/scope.json")
        self.config_path = path
        self.approvals = approval_manager
        self.resolver = resolver or self._resolve

    def _load(self):
        try:
            data = json.loads(self.config_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise PolicyDenied(f"Scope configuration unavailable or invalid: {exc}") from exc
        if not isinstance(data, dict):
            raise PolicyDenied("Scope configuration must be a JSON object")
        return data

    @staticmethod
    def _resolve(host, port):
        return sorted({item[4][0] for item in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)})

    def validate_session(self, assessment_id, target):
        config = self._load()
        if config.get("assessment_id") != assessment_id:
            raise PolicyDenied("Session assessment ID does not match configured authorization")
        if not isinstance(target, str) or not target.strip() or not target_authorized(target, config=config):
            raise PolicyDenied(f"Target is not authorized or is excluded: {target}")
        return config

    def authorize(self, *, assessment_id, target=None, tool_name, arguments,
                  impact="low", profile="passive", scope_required=True,
                  consume_approval=True):
        config = self._load()
        if not scope_required:
            return {"allowed": True, "reason": "read-only local tool", "approval_required": False}
        config = self.validate_session(assessment_id, target)

        if "url" in arguments:
            parsed = urlsplit(arguments["url"])
            scheme = parsed.scheme.casefold()
            allowed_protocols = config.get("allowed_protocols", ["http", "https"])
            if scheme not in allowed_protocols:
                raise PolicyDenied(f"Protocol is not permitted: {scheme}")
            port = parsed.port or (443 if scheme == "https" else 80)
            allowed_ports = config.get("allowed_ports", [80, 443])
            if port not in allowed_ports:
                raise PolicyDenied(f"Port is not permitted: {port}")
            host = parsed.hostname
            if not host:
                raise PolicyDenied("URL must contain a host")
            same_host = host.casefold().rstrip(".") == target.casefold().rstrip(".")
            try:
                same_host = same_host or ipaddress.ip_address(host) == ipaddress.ip_address(target)
            except ValueError:
                pass
            if not same_host:
                raise PolicyDenied("URL host does not match the assessment target")
            try:
                addresses = self.resolver(host, port)
            except OSError as exc:
                raise PolicyDenied(f"Target DNS resolution failed: {exc}") from exc
            for address in addresses:
                if target_excluded(address, config=config):
                    raise PolicyDenied(f"Resolved address is excluded: {address}")
                if not target_authorized(address, config=config) and not (
                        target_authorized(host, config=config) and not target_excluded(address, config=config)):
                    raise PolicyDenied(f"Resolved address is not authorized or is excluded: {address}")

        if profile != "passive" and not config.get("active_testing_enabled", False):
            raise PolicyDenied("Active testing is disabled in scope configuration")
        requires_approval = impact in {"high", "intrusive"}
        if requires_approval:
            if not config.get("active_testing_enabled", False):
                raise PolicyDenied("Intrusive actions require active testing to be enabled")
            approval_check = (self.approvals.consume if consume_approval else
                              self.approvals.available) if self.approvals is not None else None
            if approval_check is None or not approval_check(assessment_id, tool_name, target, arguments):
                raise PolicyDenied("A matching one-time operator approval is required")
        try:
            max_concurrent = int(config.get("max_concurrent", 1))
            rate_limit = int(config.get("rate_limit_per_minute", 12))
        except (TypeError, ValueError) as exc:
            raise PolicyDenied("Execution limits must be positive integers") from exc
        if not 1 <= max_concurrent <= 16 or rate_limit < 1:
            raise PolicyDenied("Execution limits must be positive integers")
        return {"allowed": True, "reason": "authorized by KRONOS policy",
                "approval_required": requires_approval,
                "max_concurrent": max_concurrent,
                "rate_limit_per_minute": rate_limit}
