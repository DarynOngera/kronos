"""Local Ollama workflows for wiki synthesis and combined wiki/archive queries."""

import hashlib
import json
import re
from pathlib import Path

from core.wiki import DEFAULT_WIKI, _page_files, append_operation, load_state
from workflows.rag import run_rag


def _terms(value):
    return set(re.findall(r"[\w-]+", value.casefold()))


def retrieve_wiki(query, *, root=DEFAULT_WIKI, limit=4, source=None, domain=None,
                  include_historical=False):
    root = Path(root).resolve()
    index = root / "index.md"
    if not index.exists():
        raise FileNotFoundError(f"Wiki index not found: {index}; run wiki init")
    index_text = index.read_text(encoding="utf-8")
    query_terms = _terms(query)
    state = load_state(root)
    selected = []
    for path, relative in _page_files(root):
        if relative in {"index.md", "log.md", "AGENTS.md", "conventions.md", "sources/catalog.md"} or ".history/" in relative:
            continue
        text = path.read_text(encoding="utf-8")
        metadata, _ = _split_frontmatter(text)
        if not include_historical and metadata.get("status") in {"deprecated", "revoked", "withdrawn", "superseded"}:
            continue
        if source and metadata.get("source") != source:
            continue
        if domain and metadata.get("domain") != domain:
            continue
        haystack = metadata.get("title", "") + " " + text
        overlap = 2 * len(query_terms & _terms(metadata.get("title", ""))) + len(query_terms & _terms(text))
        if not overlap:
            continue
        selected.append((overlap, relative, metadata, text))
    selected.sort(key=lambda row: (-row[0], row[1]))
    pages = []
    for overlap, relative, metadata, text in selected[:limit]:
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        pages.append({"citation_id": f"wiki:{relative}#{digest[:12]}",
                      "path": relative, "title": metadata.get("title", Path(relative).stem),
                      "sha256": digest, "text": text,
                      "page_type": metadata.get("page_type", "unknown"),
                      "doc_ids": [item.get("doc_id") for item in metadata.get("source_records", [])
                                  if isinstance(item, dict) and item.get("doc_id")]
                                 or ([metadata["doc_id"]] if metadata.get("doc_id") else []),
                      "status": metadata.get("status", "unknown"),
                      "relevance_overlap": overlap,
                      "indexed": relative in state.get("pages", {}) or relative == "index.md"})
    return {"index_read": True, "index_sha256": hashlib.sha256(index_text.encode()).hexdigest(),
            "pages": pages}


def _split_frontmatter(text):
    from core.wiki import parse_frontmatter
    return parse_frontmatter(text)


def query_wiki(question, *, root=DEFAULT_WIKI, source=None, domain=None, role="general",
               limit=20, phrase=False, max_context_tokens=None, model_chat=None,
               db_path=None, commit_log=True, include_historical=False,
               archive_enabled=True, user_evidence=None, target=None, record_log=True,
               retrieval_query=None):
    search_query = retrieval_query or question
    found = retrieve_wiki(search_query, root=root, limit=4, source=source, domain=domain,
                          include_historical=include_historical)
    kwargs = {"wiki_pages": found["pages"], "source": source, "domain": domain,
              "role": role, "limit": limit, "phrase": phrase,
              "max_context_tokens": max_context_tokens, "db_path": db_path,
              "archive_enabled": archive_enabled, "user_evidence": user_evidence,
              "target": target, "retrieval_query": search_query}
    if model_chat is not None:
        kwargs["model_chat"] = model_chat
    result = run_rag(question, **kwargs)
    result["wiki_retrieval"] = {key: value for key, value in found.items() if key != "pages"}
    result["wiki_retrieval"]["pages"] = [{key: page[key] for key in
                                          ("citation_id", "path", "title", "sha256", "status", "relevance_overlap")}
                                         for page in found["pages"]]
    if record_log:
        append_operation(root, "query", f"question={question[:120]} wiki_pages={len(found['pages'])}", commit=commit_log)
    return result


def synthesize_records(source, records, *, role="security"):
    """Ask Ollama for bounded synthesis, retaining only cited source IDs."""
    from core.ollama_client import chat
    if not records or len(records) > 5:
        raise ValueError("Synthesis requires one to five source records")
    payload = []
    for row, metadata, page in records:
        payload.append({"doc_id": metadata["doc_id"], "title": row[4],
                        "source": metadata["source"], "source_sha256": metadata["source_sha256"],
                        "text": metadata["record"].get("text", "")[:2400], "wiki_page": page})
    prompt = ("Write a concise security synthesis grounded only in the supplied source record. "
              "Return one JSON object with string fields title and summary; arrays claims, conflicts, unverified. "
              "Each claim must contain kind (model_synthesis or inference), a concise text field, and source_ids "
              "containing the exact cited record ID. Keep at most 2 claims, each below 35 words; summary below 40 words. "
              "Conflicts, when present, contain existing_claim, new_claim, and source_ids and are unresolved suggestions. "
              "Do not copy this instruction, invent citations, repeat the source text, or make unsupported claims. "
              "If evidence does not support a synthesis, use an empty claims array and explain the gap in unverified.\n\n" +
              json.dumps(payload, ensure_ascii=False))
    response = chat(prompt, role=role,
                    system="You are a careful security knowledge curator. Preserve provenance and uncertainty.",
                    num_ctx=4096, num_predict=512, json_mode=True)
    try:
        data = json.loads(response["response"])
    except (KeyError, json.JSONDecodeError) as exc:
        raise ValueError(f"Ollama returned malformed synthesis JSON: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("summary"), str) or not isinstance(data.get("claims"), list):
        raise ValueError("Ollama synthesis JSON is missing a summary string or claims array")
    valid_ids = {metadata["doc_id"] for _, metadata, _ in records}
    cleaned = []
    for claim in data.get("claims", []):
        ids = [item for item in claim.get("source_ids", []) if item in valid_ids]
        if ids and isinstance(claim.get("text"), str):
            cleaned.append({"kind": claim.get("kind", "model_synthesis"),
                            "text": claim["text"], "source_ids": ids})
    data["claims"] = cleaned
    conflicts = []
    for item in data.get("conflicts", []):
        ids = [value for value in item.get("source_ids", []) if value in valid_ids]
        if ids:
            conflicts.append({**item, "source_ids": ids})
    data["inference_metrics"] = response.get("metrics", {})
    return data.get("title", f"{source.title()} security synthesis"), data, conflicts
