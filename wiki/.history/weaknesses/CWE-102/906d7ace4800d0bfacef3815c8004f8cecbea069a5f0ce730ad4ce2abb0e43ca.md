---
page_type: "source_record"
title: "Struts: Duplicate Validation Forms"
source: "cwe"
doc_id: "CWE-102"
domain: ""
source_records: [{"doc_id": "CWE-102", "source": "cwe", "source_path": "staging/cwe/20261220T031448Z/cwec_v5.1.xml", "source_sha256": "80a5cc6afa1a8921a914cd7a36b46cdea8581f56ee634a948b20e9fa7ee84d8e", "source_version": "5.1", "collected_at": "2026-12-20T03:14:57.753253+00:00", "original_urls": []}]
related_ids: []
related_pages: []
status: "current"
trust: "original-source-facts"
---
# Struts: Duplicate Validation Forms

## Source facts

- **Record ID:** `CWE-102`
- **Source:** `cwe`
- **Source version:** `5.1`
- **Collected snapshot:** `20261220T031448Z` (2026-12-20T03:14:57.753253+00:00)
- **Status:** `"Incomplete"`
- **Abstraction:** `"Variant"`
- **Archived source file:** [staging/cwe/20261220T031448Z/cwec_v5.1.xml](../../archive/staging/cwe/20261220T031448Z/cwec_v5.1.xml)

**Original source URL:** not captured in the normalized record.

### Normalized source text (verbatim)

> The product uses multiple Struts validation forms with the same name. Common_Consequences: Integrity Unexpected State If two validation forms have the same name, the Struts Validator arbitrarily chooses one of the forms to use for input validation and discards the other. This decision might not correspond to the programmer's expectations, possibly leading to resultant weaknesses. Moreover, it indicates that the validation logic is not up-to-date, and can indicate that other, more subtle validation errors are present. Detection_Methods: Automated Static Analysis Automated static analysis, commonly referred to as Static Application Security Testing (SAST), can find some instances of this weakness by analyzing source code (or binary/compiled code) without having to execute it. Typically, this is done by building a model of data flow and control flow, then searching for potentially-vulnerable patterns that connect "sources" (origins of input) with "sinks" (destinations where the data interacts with external components, a lower layer such as the OS, etc.) Potential_Mitigations: Implementation The DTD or schema validation will not catch the duplicate occurrence of the same form name. To find the issue in the implementation, manual checks or automated static analysis could be applied to the xml configuration files.

## Model synthesis

No generated synthesis is merged into this source-record page. See separately cited concept or analysis pages.

## Inferences

None added to this source-record page.

## Unverified claims

None added to this source-record page.

## Related pages

No resolved cross-reference is recorded yet.
