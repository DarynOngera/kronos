"""Initial KRONOS tool adapters: local archive search and passive HTTP headers."""

from datetime import datetime, timezone
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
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
        scope_required=True))
