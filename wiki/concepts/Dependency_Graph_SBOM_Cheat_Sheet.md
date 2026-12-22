---
page_type: "source_record"
entity_type: "concept"
title: "Dependency Graph SBOM - OWASP Cheat Sheet Series"
source: "owasp"
doc_id: "Dependency_Graph_SBOM_Cheat_Sheet"
domain: ""
source_records: [{"doc_id": "Dependency_Graph_SBOM_Cheat_Sheet", "source": "owasp", "source_path": "staging/owasp/20261220T031541Z/site/cheatsheets/Dependency_Graph_SBOM_Cheat_Sheet.html", "source_sha256": "80bd63eed4ff28af63a0fa5e6fd765ea78e5c63f436381afbf4d8eaf2fe0176b", "source_version": "not captured", "collected_at": "2026-12-20T03:15:44.575112+00:00", "original_urls": []}]
related_ids: []
related_pages: []
status: "current"
trust: "original-source-facts"
---
# Dependency Graph SBOM - OWASP Cheat Sheet Series

## Source facts

- **Record ID:** `Dependency_Graph_SBOM_Cheat_Sheet`
- **Source:** `owasp`
- **Source version:** `not captured`
- **Collected snapshot:** `20261220T031541Z` (2026-12-20T03:15:44.575112+00:00)
- **Archived source file:** [staging/owasp/20261220T031541Z/site/cheatsheets/Dependency_Graph_SBOM_Cheat_Sheet.html](../../archive/staging/owasp/20261220T031541Z/site/cheatsheets/Dependency_Graph_SBOM_Cheat_Sheet.html)

**Original source URL:** not captured in the normalized record.

### Normalized source text (verbatim)

> Dependency Graph SBOM - OWASP Cheat Sheet Series Skip to content Dependency Graph & SBOM Best Practices Cheat Sheet ¶ Introduction ¶ A software bill of materials (SBOM) inventories software components; a dependency graph records their relationships. Use both to locate vulnerable components in releases and deployments. The CycloneDX SBOM guide describes these capabilities. Capture components and relationships ¶ Use a standard machine-readable format such as CycloneDX. Capture: Component names, versions, suppliers, package identifiers, and hashes where available. Direct and transitive dependency relationships: components used directly and those brought in by other components. The product described, SBOM author, generation time, and generator identity/version. Record incomplete or unknown coverage explicitly. A component missing from an SBOM is not evidence that it is absent from the software. The CycloneDX guide covers metadata and completeness declarations. Generate for each release ¶ Automate generation after dependency resolution, then reconcile the inventory with the final package or container image. Include bundled libraries and operating system packages where applicable; manifests alone can misrepresent shipped contents. Record generation scope and known gaps. The CycloneDX generation guidance recommends comparing build artifacts with the SBOM and correcting discrepancies. Validate the document against its format's schema before publication or ingestion, and separately check the metadata and relationships listed above. Passing these checks does not establish inventory completeness. Keep each release's inventory distinct. For pipeline hardening, follow the CI/CD Security Cheat Sheet . Bind and verify release evidence ¶ Bind the SBOM to the final artifact's cryptographic digest through a signed attestation: a signed statement identifying the artifact and its SBOM. Signing the artifact and SBOM separately does not establish that relationship. An SBOM attestation describes inventory; build provenance separately records how the artifact was produced. Use SLSA's provenance verification checks as a model for verifying release evidence before installation or deployment: validate signatures, allowed signer identities, the artifact digest, and the expected attestation type. For build provenance, also check the expected builder identity, source repository, build type, and parameters. Reject missing, invalid, or unexpected evidence when your trust policy requires it. Valid signatures authenticate claims and protect their integrity. They do not prove that an SBOM is accurate or complete, that software is safe, or that a trusted builder has not been compromised. Preserve original SBOMs and signed evidence alongside each release, even when importing inventory into another system. Restrict write access and limit sharing of sensitive metadata. CISA's SBOM consumption guidance covers validation and original-document retention. See the Software Supply Chain Security Cheat Sheet for broader controls. Use inventory for vulnerability response ¶ Map release SBOMs to deployed systems and reassess components when new advisories arrive. Prioritize direct and transitive dependencies by exploitability, exposure, and impact; dependency depth alone does not determine risk. Use the graph to identify which parent dependency brings in an affected component. Vulnerability Exploitability eXchange (VEX) documents state whether a vulnerability affects a particular product. Before accepting a "not affected" claim, authenticate the issuer, verify document integrity, and assess its justification against the exact product version and deployment conditions. CISA's consumption guidance recommends checking VEX veracity and reassessing risk over time. Use the Vulnerable Dependency Management Cheat Sheet to select and verify remediation. After rebuilding, compare the new SBOM with the previous release and update deployment mappings. An updated inventory does not by itself prove that the vulnerability is fixed or the mitigations work. References ¶ OWASP CycloneDX: Authoritative Guide to SBOM CISA: Recommended Practices for Software Bill of Materials Consumption

## Model synthesis

No generated synthesis is merged into this source-record page. See separately cited concept or analysis pages.

## Inferences

None added to this source-record page.

## Unverified claims

None added to this source-record page.

## Related pages

No resolved cross-reference is recorded yet.
