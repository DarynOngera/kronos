"""Structured, provenance-preserving access to the KRONOS SQLite index."""

from dataclasses import asdict, dataclass
from collections import Counter
from pathlib import Path
import re
import sqlite3
from contextlib import closing

from archive.search import DB, IDENTIFIER_PATTERN, search as sqlite_search

EMBEDDED_ID = re.compile(
    r"\b(?:CVE-\d{4}-\d+|CWE-\d+|T\d{4}(?:\.\d{3})?|[CGSME]\d{4})\b",
    re.I,
)


@dataclass(frozen=True)
class SearchResult:
    doc_id: str
    citation_id: str
    source: str
    document_type: str
    domain: str
    title: str
    source_file: str
    source_sha256: str
    snippet: str
    score: float
    rank: int
    matched_query: str
    method: str

    def as_dict(self):
        return asdict(self)


@dataclass
class RetrievalTrace:
    query: str
    processed_query: str
    expanded_queries: list
    fallback_used: bool
    source_filter: str | None
    domain_filter: str | None
    include_historical: bool
    results: list

    def as_dict(self):
        return {
            "query": self.query,
            "processed_query": self.processed_query,
            "expanded_queries": self.expanded_queries,
            "fallback_used": self.fallback_used,
            "source_filter": self.source_filter,
            "domain_filter": self.domain_filter,
            "include_historical": self.include_historical,
            "results": [row.as_dict() for row in self.results],
        }


# Deliberately small, explicit alternatives. Each is searched independently;
# alternatives are never ANDed together with the user's words.
TERM_EXPANSIONS = (
    (re.compile(r"\bsql injection\b", re.I),
     ("SQL injection prevention", "CWE-89", "query parameterization")),
    (re.compile(r"\b(?:prepared statements?|parameteri[sz](?:ed|ation))\b", re.I),
     ("query parameterization", "SQL injection prevention")),
    (re.compile(r"\b(?:browser script injection|xss)\b", re.I),
     ("cross site scripting",)),
    (re.compile(r"\b(?:server side request forgery|ssrf)\b", re.I),
     ("server side request forgery prevention",)),
    (re.compile(r"\b(?:websocket origin validation|websocket security)\b", re.I),
     ("CWE-1385", "WebSocket security")),
    (re.compile(r"\b(?:untrusted object deserialization|insecure deserialization)\b", re.I),
     ("CWE-502", "deserialization")),
    (re.compile(r"\b(?:xml external entit(?:y|ies)|xxe)\b", re.I),
     ("CWE-611", "XML external entity prevention")),
    (re.compile(r"\b(?:operating system command injection|os command injection)\b", re.I),
     ("OS_Command_Injection_Defense_Cheat_Sheet", "CWE-78")),
    (re.compile(r"\b(?:directory traversal|path traversal)\b", re.I),
     ("path traversal prevention", "CWE-23")),
    (re.compile(r"\b(?:phishing social engineering|social engineering)\b", re.I),
     ("T1566", "phishing")),
    (re.compile(r"\b(?:powershell command execution sub.?technique)\b", re.I),
     ("T1059.001", "PowerShell")),
    (re.compile(r"\b(?:remote administration services technique)\b", re.I),
     ("T1021", "Remote Services")),
    (re.compile(r"\b(?:user runs malicious file technique)\b", re.I),
     ("T1204", "User Execution")),
    (re.compile(r"\b(?:tls secure transport configuration)\b", re.I),
     ("transport layer protection", "transport layer security")),
)


def _expanded_queries(query):
    found = []
    for pattern, alternatives in TERM_EXPANSIONS:
        if pattern.search(query):
            found.extend(alternatives)
    original = query.casefold().strip()
    return list(dict.fromkeys(item for item in found if item.casefold() != original))


def _process_query(query):
    value = query.strip()
    value = re.sub(r"^(?:please\s+)?(?:explain|describe|define|summari[sz]e)\s+", "", value, flags=re.I)
    value = re.sub(r"^(?:please\s+)?(?:what\s+is|what\s+are|how\s+(?:do\s+i|can\s+i|to)|tell\s+me\s+about)\s+", "", value, flags=re.I)
    return value.strip(" \t\r\n?!.:") or query.strip()


def _convert(row, rank, matched_query, method):
    return SearchResult(
        doc_id=row[0], citation_id=row[0], source=row[1], document_type=row[2], domain=row[3],
        title=row[4], source_file=row[5], source_sha256=row[6],
        snippet=row[7] or "", score=float(row[8]), rank=rank,
        matched_query=matched_query, method=method,
    )


def _key(item):
    return item.doc_id, item.source_file, item.domain


def _matches(query, source, domain, phrase, include_historical, db_path):
    _kind, rows = sqlite_search(query, source=source, limit=100, phrase=phrase,
                                include_historical=include_historical, db_path=db_path,
                                domain=domain)
    return rows


def retrieve(query, *, source=None, domain=None, limit=10, phrase=False,
             include_historical=False, db_path=DB, expand=True):
    """Retrieve documents with explicit expansion/fallback trace metadata."""
    if not Path(db_path).is_file():
        raise FileNotFoundError(
            f"KRONOS search index not found: {db_path}. Prepare the archive and run "
            "`python3 archive/build_index.py`; see the README archive setup instructions."
        )
    if not query or not query.strip():
        return RetrievalTrace(query or "", query or "", [], False, source, domain,
                              include_historical, [])
    if not 1 <= limit <= 100:
        raise ValueError("Limit must be between 1 and 100")

    original_query = query.strip()
    processed_query = _process_query(original_query)
    selected = []
    seen = set()
    identifiers = list(dict.fromkeys(match.group(0).upper()
                                    for match in EMBEDDED_ID.finditer(processed_query)))
    for identifier in identifiers:
        for row in _matches(identifier, source, domain, False, include_historical, db_path):
            item = _convert(row, len(selected) + 1, identifier, "identifier")
            if domain and item.domain != domain:
                continue
            if _key(item) not in seen:
                seen.add(_key(item))
                selected.append(item)

    primary = ([] if IDENTIFIER_PATTERN.fullmatch(processed_query) else
               _matches(processed_query, source, domain, phrase, include_historical, db_path))
    for row in primary:
        item = _convert(row, len(selected) + 1, processed_query, "bm25")
        if domain and item.domain != domain:
            continue
        if _key(item) not in seen:
            seen.add(_key(item))
            selected.append(item)

    expansions = _expanded_queries(processed_query) if expand and len(selected) < limit else []
    for alternative in expansions:
        rows = _matches(alternative, source, domain, phrase=False,
                        include_historical=include_historical, db_path=db_path)
        for row in rows:
            item = _convert(row, len(selected) + 1, alternative, "expansion")
            if domain and item.domain != domain:
                continue
            if _key(item) not in seen:
                seen.add(_key(item))
                selected.append(item)
                if len(selected) >= limit:
                    break
        if len(selected) >= limit:
            break

    fallback = False
    if not selected and not identifiers:
        fallback = True
        terms = re.findall(r"[\w]+", processed_query, flags=re.UNICODE)
        terms = sorted({term for term in terms if len(term) >= 4}, key=lambda term: (-len(term), term.casefold()))
        for term in terms[:4]:
            rows = _matches(term, source, domain, phrase=False,
                            include_historical=include_historical, db_path=db_path)
            for row in rows:
                item = _convert(row, len(selected) + 1, term, "fallback")
                if domain and item.domain != domain:
                    continue
                if _key(item) not in seen:
                    seen.add(_key(item))
                    selected.append(item)
                    if len(selected) >= limit:
                        break
            if len(selected) >= limit:
                break

    selected = selected[:limit]
    counts = Counter(item.doc_id for item in selected)
    selected = [SearchResult(
        **{**item.as_dict(), "rank": index,
           "citation_id": (f"{item.doc_id}#{item.source_sha256[:12]}"
                           if counts[item.doc_id] > 1 else item.doc_id)})
        for index, item in enumerate(selected, 1)]
    used_expansions = list(dict.fromkeys(item.matched_query for item in selected
                                         if item.method == "expansion"))
    return RetrievalTrace(original_query, processed_query, used_expansions, fallback, source, domain,
                          include_historical, selected)


def merge_retrieval_traces(query, traces, *, limit=20):
    """Merge independently retrieved queries without losing per-result provenance."""
    if not 1 <= limit <= 100:
        raise ValueError("Limit must be between 1 and 100")
    selected, seen = [], set()
    for trace in traces:
        for result in trace.results:
            key = _key(result)
            if key in seen:
                continue
            seen.add(key)
            selected.append(result)
            if len(selected) >= limit:
                break
        if len(selected) >= limit:
            break
    return RetrievalTrace(
        query="; ".join(query), processed_query="; ".join(query),
        expanded_queries=list(dict.fromkeys(q for trace in traces
                                            for q in trace.expanded_queries)),
        fallback_used=any(trace.fallback_used for trace in traces),
        source_filter=None, domain_filter=None,
        include_historical=any(trace.include_historical for trace in traces),
        results=[SearchResult(**{**item.as_dict(), "rank": rank})
                 for rank, item in enumerate(selected, 1)],
    )


def load_document(result, db_path=DB):
    """Load the exact indexed text/record identified by a search result."""
    with closing(sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)) as conn:
        row = conn.execute(
            "SELECT text, record_json FROM documents WHERE doc_id = ? AND source_file = ? LIMIT 1",
            (result.doc_id, result.source_file),
        ).fetchone()
    if row is None:
        raise LookupError(f"Indexed document disappeared: {result.doc_id}")
    return row[0], row[1]
