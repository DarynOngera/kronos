"""KRONOS archive, passive HTTP, CORS and TLS tool adapters."""

from datetime import datetime, timezone
import socket
import ssl
import time
import secrets
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from core.retrieval import retrieve
from harness.tool_registry import Tool


class ToolExecutionError(RuntimeError):
    pass


class SearchArchive:
    def __call__(self, session, arguments, *, timeout_seconds):
        trace = retrieve(arguments["query"], source=arguments.get("source"),
                         limit=arguments.get("limit", 10))
        return {"query": trace.query, "results": [item.as_dict() for item in trace.results],
                "retrieval_trace": trace.as_dict()}


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, new_url):
        return None


class InspectHttpHeaders:
    def __call__(self, session, arguments, *, timeout_seconds):
        url = arguments["url"]
        parsed = urlsplit(url)
        if parsed.username or parsed.password or parsed.fragment:
            raise ToolExecutionError("URL credentials and fragments are not accepted")
        if parsed.hostname.casefold().rstrip(".") != session["target"].casefold().rstrip("."):
            # Policy performs address-level authorization; this adapter also
            # binds requests to the session target to prevent target hopping.
            try:
                import ipaddress
                same_ip = ipaddress.ip_address(parsed.hostname) == ipaddress.ip_address(session["target"])
            except ValueError:
                same_ip = False
            if not same_ip:
                raise ToolExecutionError("URL host does not match the assessment target")
        request = Request(url, method="HEAD", headers={"User-Agent": "KRONOS/2 passive-header-inspector"})
        opener = build_opener(ProxyHandler({}), _NoRedirect())
        started = time.monotonic()
        try:
            response = opener.open(request, timeout=timeout_seconds)
            status = response.status
            headers = [list(item) for item in response.headers.items()]
            response.close()
        except HTTPError as response:
            status, headers = response.code, [list(item) for item in response.headers.items()]
            response.close()
        except (URLError, TimeoutError, OSError) as exc:
            raise ToolExecutionError(f"HTTP header inspection failed: {exc}") from exc
        return {"url": url, "method": "HEAD", "status": status,
                "headers": headers, "redirects_followed": 0,
                "duration_ms": round((time.monotonic() - started) * 1000, 2),
                "observed_at": datetime.now(timezone.utc).isoformat(),
                "classification": "Observed"}


class InspectCors:
    def __call__(self, session, arguments, *, timeout_seconds):
        url = arguments["url"]
        request = Request(url, method="OPTIONS", headers={
            "Origin": "https://kronos-assessment.invalid",
            "Access-Control-Request-Method": "GET",
            "User-Agent": "KRONOS/2 passive-cors-inspector",
        })
        opener = build_opener(ProxyHandler({}), _NoRedirect())
        started = time.monotonic()
        try:
            response = opener.open(request, timeout=timeout_seconds)
            status, headers = response.status, [list(item) for item in response.headers.items()]
            response.close()
        except HTTPError as response:
            status, headers = response.code, [list(item) for item in response.headers.items()]
            response.close()
        except (URLError, TimeoutError, OSError) as exc:
            raise ToolExecutionError(f"CORS preflight inspection failed: {exc}") from exc
        normalized = {key.casefold(): value for key, value in headers}
        return {"url": url, "method": "OPTIONS", "status": status,
                "allow_origin": normalized.get("access-control-allow-origin", ""),
                "allow_credentials": normalized.get("access-control-allow-credentials", ""),
                "allow_methods": normalized.get("access-control-allow-methods", ""),
                "allow_headers": normalized.get("access-control-allow-headers", ""),
                "http_allow": normalized.get("allow", ""),
                "duration_ms": round((time.monotonic() - started) * 1000, 2),
                "observed_at": datetime.now(timezone.utc).isoformat(),
                "classification": "Observed"}


class InspectTls:
    def __call__(self, session, arguments, *, timeout_seconds):
        parsed = urlsplit(arguments["url"])
        if parsed.scheme != "https" or not parsed.hostname:
            raise ToolExecutionError("TLS inspection requires an HTTPS target")
        port = parsed.port or 443
        started = time.monotonic()
        try:
            context = ssl.create_default_context()
            with socket.create_connection((parsed.hostname, port), timeout=timeout_seconds) as raw:
                with context.wrap_socket(raw, server_hostname=parsed.hostname) as stream:
                    certificate = stream.getpeercert()
                    cipher = stream.cipher() or ("", "", 0)
                    return {"url": arguments["url"], "tls_version": stream.version(),
                            "cipher": cipher[0], "cipher_protocol": cipher[1], "cipher_bits": cipher[2],
                            "certificate_subject": str(certificate.get("subject", ())),
                            "certificate_issuer": str(certificate.get("issuer", ())),
                            "certificate_not_after": certificate.get("notAfter") or "",
                            "duration_ms": round((time.monotonic() - started) * 1000, 2),
                            "observed_at": datetime.now(timezone.utc).isoformat(),
                            "classification": "Observed"}
        except (OSError, ssl.SSLError) as exc:
            raise ToolExecutionError(f"TLS inspection failed: {exc}") from exc


class TestReflectedMarker:
    """Send a harmless inert marker with GET and check whether it is reflected."""

    def __call__(self, session, arguments, *, timeout_seconds):
        parsed = urlsplit(arguments["url"])
        marker = "KRONOS_REFLECTION_" + secrets.token_hex(8)
        query = parse_qsl(parsed.query, keep_blank_values=True)
        query.append(("kronos_reflection_probe", marker))
        request_url = urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/",
                                  urlencode(query), ""))
        request = Request(request_url, method="GET",
                          headers={"User-Agent": "KRONOS/2 authorized-reflection-check"})
        opener = build_opener(ProxyHandler({}), _NoRedirect())
        started = time.monotonic()
        try:
            response = opener.open(request, timeout=timeout_seconds)
            status = response.status
            body = response.read(128 * 1024 + 1)
            response.close()
        except HTTPError as response:
            status = response.code
            body = response.read(128 * 1024 + 1)
            response.close()
        except (URLError, TimeoutError, OSError) as exc:
            raise ToolExecutionError(f"Reflection marker check failed: {exc}") from exc
        truncated = len(body) > 128 * 1024
        body = body[:128 * 1024].decode("utf-8", errors="replace")
        return {"url": request_url, "method": "GET", "status": status,
                "marker": marker, "reflected": marker in body,
                "body_bytes_examined": len(body.encode("utf-8")), "body_truncated": truncated,
                "duration_ms": round((time.monotonic() - started) * 1000, 2),
                "observed_at": datetime.now(timezone.utc).isoformat(),
                "classification": "Observed"}


def register_default_tools(registry):
    registry.register(Tool(
        name="search_archive", description="Search the local KRONOS archive without network execution.",
        schema={"type": "object", "properties": {
            "query": {"type": "string", "minLength": 1, "maxLength": 500},
            "source": {"type": "string", "maxLength": 40},
            "limit": {"type": "integer", "minimum": 1, "maximum": 20}},
            "required": ["query"], "additionalProperties": False},
        adapter=SearchArchive(),
        output_schema={"type": "object", "properties": {
            "query": {"type": "string"},
            "results": {"type": "array", "items": {"type": "object", "additionalProperties": True}},
            "retrieval_trace": {"type": "object", "additionalProperties": True}},
            "required": ["query", "results", "retrieval_trace"], "additionalProperties": False},
        impact="none", scope_required=False))
    registry.register(Tool(
        name="inspect_http_headers", description="Send one passive HTTP HEAD request to the session target.",
        schema={"type": "object", "properties": {
            "url": {"type": "string", "minLength": 8, "maxLength": 2048}},
            "required": ["url"], "additionalProperties": False},
        adapter=InspectHttpHeaders(),
        output_schema={"type": "object", "properties": {
            "url": {"type": "string"}, "method": {"type": "string"},
            "status": {"type": "integer"}, "headers": {"type": "array",
                "items": {"type": "array", "items": {"type": "string"}, "maxItems": 2}},
            "redirects_followed": {"type": "integer"}, "duration_ms": {"type": "number"},
            "observed_at": {"type": "string"}, "classification": {"type": "string"}},
            "required": ["url", "method", "status", "headers", "redirects_followed",
                         "duration_ms", "observed_at", "classification"],
            "additionalProperties": False},
        impact="low", profile="passive", timeout_seconds=5,
        scope_required=True, target_schemes=("http", "https")))
    registry.register(Tool(
        name="inspect_cors", description="Send one passive OPTIONS request to inspect CORS response policy.",
        schema={"type": "object", "properties": {
            "url": {"type": "string", "minLength": 8, "maxLength": 2048}},
            "required": ["url"], "additionalProperties": False},
        adapter=InspectCors(),
        output_schema={"type": "object", "properties": {
            "url": {"type": "string"}, "method": {"type": "string"}, "status": {"type": "integer"},
            "allow_origin": {"type": "string"}, "allow_credentials": {"type": "string"},
            "allow_methods": {"type": "string"}, "allow_headers": {"type": "string"},
            "http_allow": {"type": "string"},
            "duration_ms": {"type": "number"}, "observed_at": {"type": "string"},
            "classification": {"type": "string"}},
            "required": ["url", "method", "status", "duration_ms", "observed_at", "classification"],
            "additionalProperties": False},
        impact="low", profile="passive", timeout_seconds=5,
        scope_required=True, target_schemes=("http", "https")))
    registry.register(Tool(
        name="inspect_tls", description="Perform a verified TLS handshake and collect certificate metadata.",
        schema={"type": "object", "properties": {
            "url": {"type": "string", "minLength": 9, "maxLength": 2048}},
            "required": ["url"], "additionalProperties": False},
        adapter=InspectTls(),
        output_schema={"type": "object", "properties": {
            "url": {"type": "string"}, "tls_version": {"type": "string"},
            "cipher": {"type": "string"}, "cipher_protocol": {"type": "string"},
            "cipher_bits": {"type": "integer"},
            "certificate_subject": {"type": "string"},
            "certificate_issuer": {"type": "string"},
            "certificate_not_after": {"type": "string"}, "duration_ms": {"type": "number"},
            "observed_at": {"type": "string"}, "classification": {"type": "string"}},
            "required": ["url", "tls_version", "cipher", "cipher_protocol", "cipher_bits",
                         "certificate_subject", "certificate_issuer",
                         "certificate_not_after", "duration_ms", "observed_at", "classification"],
            "additionalProperties": False},
        impact="low", profile="passive", timeout_seconds=5,
        scope_required=True, target_schemes=("https",)))
    registry.register(Tool(
        name="test_reflected_marker", description="Send an inert unique GET query marker and check response reflection.",
        schema={"type": "object", "properties": {
            "url": {"type": "string", "minLength": 8, "maxLength": 2048}},
            "required": ["url"], "additionalProperties": False},
        adapter=TestReflectedMarker(),
        output_schema={"type": "object", "properties": {
            "url": {"type": "string"}, "method": {"type": "string"}, "status": {"type": "integer"},
            "marker": {"type": "string"}, "reflected": {"type": "boolean"},
            "body_bytes_examined": {"type": "integer"}, "body_truncated": {"type": "boolean"},
            "duration_ms": {"type": "number"}, "observed_at": {"type": "string"},
            "classification": {"type": "string"}},
            "required": ["url", "method", "status", "marker", "reflected", "body_bytes_examined",
                         "body_truncated", "duration_ms", "observed_at", "classification"],
            "additionalProperties": False},
        impact="medium", profile="active", timeout_seconds=5,
        scope_required=True, target_schemes=("http", "https")))
    registry.register_profile("web_baseline", ("inspect_http_headers", "inspect_cors", "inspect_tls"))
    registry.register_profile("web_active_safe", ("inspect_http_headers", "inspect_cors",
                                                   "inspect_tls", "test_reflected_marker"))
