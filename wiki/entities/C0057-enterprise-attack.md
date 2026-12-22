---
page_type: "source_record"
entity_type: "entity"
title: "3CX Supply Chain Attack"
source: "mitre-attack"
doc_id: "campaign--4fd53ccc-c6b1-4e3c-abe8-a456d46d789e"
domain: "enterprise-attack"
source_records: [{"doc_id": "campaign--4fd53ccc-c6b1-4e3c-abe8-a456d46d789e", "source": "mitre-attack", "source_path": "staging/attack/20261220T031457Z/attack-stix-data-20.1/enterprise-attack/enterprise-attack.json", "source_sha256": "539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5", "source_version": "20.1", "collected_at": "2026-12-20T03:15:41.141074+00:00", "original_urls": []}]
related_ids: []
related_pages: []
status: "current"
trust: "original-source-facts"
---
# 3CX Supply Chain Attack

## Source facts

- **Record ID:** `campaign--4fd53ccc-c6b1-4e3c-abe8-a456d46d789e`
- **Source:** `mitre-attack`
- **Source version:** `20.1`
- **Collected snapshot:** `20261220T031457Z` (2026-12-20T03:15:41.141074+00:00)
- **Domain:** `"enterprise-attack"`
- **External Ids:** `["C0057"]`
- **Archived source file:** [staging/attack/20261220T031457Z/attack-stix-data-20.1/enterprise-attack/enterprise-attack.json](../../archive/staging/attack/20261220T031457Z/attack-stix-data-20.1/enterprise-attack/enterprise-attack.json)

**Original source URL:** not captured in the normalized record.

### Normalized source text (verbatim)

> The [3CX Supply Chain Attack](https://attack.mitre.org/campaigns/C0057) was the first publicly reported case of one supply chain compromise triggering another, leading to a cascading, two-stage intrusion. The initial supply chain attack began when a 3CX employee downloaded and executed a trojanized, end-of-life version of the X_Trader trading software from Trading Technologies. This provided UNC4736, a threat cluster associated with [AppleJeus](https://attack.mitre.org/groups/G1049), access to the 3CX environment. From there UNC4736 compromised the Windows and macOS build environments used to distribute the 3CX desktop application to their customers.(Citation: Mandiant 3cx UNC4736 2023) While 3CX serves more than 600,000 customers and 12 million users, only a subset of systems were affected. Subsequent targeting focused on victims in the defense and cryptocurrency sectors, where attackers deployed secondary payloads such as Gopuram for credential theft and persistence.(Citation: Kaspersky 3CX Gopuram 2023) The campaign began in late 2022 and was disrupted after security vendors publicly reported the compromise in March 2023.(Citation: 3cx official statement 2023)(Citation: Krebs 3cx overview 2023) ['3CX Supply Chain Attack']

## Model synthesis

No generated synthesis is merged into this source-record page. See separately cited concept or analysis pages.

## Inferences

None added to this source-record page.

## Unverified claims

None added to this source-record page.

## Related pages

No resolved cross-reference is recorded yet.
