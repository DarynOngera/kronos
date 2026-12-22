# KRONOS retrieval benchmark baseline

This report evaluates the existing SQLite FTS5 engine. It does not tune ranking.

## Reproduction

```sh
python3 -m benchmarks.retrieval.evaluate
```

Dataset SHA-256: `0ccdee8aa630ff7c9e546c415cf5cd6341f69928e5bb826546c70f76e08498c4`

## Corpus and coverage

Indexed documents: 43,044
Identifier mappings: 49,604
Labeled queries evaluated: 38
Queries explicitly marked absent from corpus: 2
Absent-coverage cases are excluded from retrieval metrics. ATT&CK historical records are excluded by the search default.

## Baseline metrics

| Metric | Score |
|---|---:|
| Recall@5 | 0.6447 |
| Recall@10 | 0.6974 |
| MRR | 0.5849 |
| Precision@5 | 0.1421 |
| Exact identifier accuracy | 1.0000 (12/12) |

Metrics are macro averages over evaluated queries. Precision@5 divides by 5, including when fewer than five records are returned. Duplicate database rows with the same `doc_id` are collapsed because labels identify archived documents by `doc_id`.

## Poor retrieval cases

- **prepared statements protect against SQL injection** — Recall@10 0.00; missed `SQL_Injection_Prevention_Cheat_Sheet`. Top retrieved IDs: `Secure_Application_Development_Cheat_Sheet, Ruby_on_Rails_Cheat_Sheet, Symfony_Cheat_Sheet, gRPC_Security_Cheat_Sheet`. Likely cause under current lexical AND matching: literal AND terms absent from target text: `protect`.
- **prevent browser script injection** — Recall@10 0.00; missed `Cross_Site_Scripting_Prevention_Cheat_Sheet`. Top retrieved IDs: `CWE-82, Browser_Extension_Vulnerabilities_Cheat_Sheet, DOM_Clobbering_Prevention_Cheat_Sheet, CWE-83, CWE-81`. Likely cause under current lexical AND matching: target contains all query terms but fell below rank 10.
- **untrusted object deserialization risks** — Recall@10 0.50; missed `CWE-502`. Top retrieved IDs: `Deserialization_Cheat_Sheet, NoSQL_Security_Cheat_Sheet, Secure_Application_Development_Cheat_Sheet, DotNet_Security_Cheat_Sheet, Secure_Code_Review_Cheat_Sheet`. Likely cause under current lexical AND matching: literal AND terms absent from target text: `risks`.
- **XML external entity prevention** — Recall@10 0.50; missed `CWE-611`. Top retrieved IDs: `XML_External_Entity_Prevention_Cheat_Sheet, XPath_Injection_Prevention_Cheat_Sheet, XML_Security_Cheat_Sheet, Web_Service_Security_Cheat_Sheet, Secure_Application_Development_Cheat_Sheet`. Likely cause under current lexical AND matching: literal AND terms absent from target text: `prevention`.
- **operating system command injection defense** — Recall@10 0.00; missed `OS_Command_Injection_Defense_Cheat_Sheet`. Top retrieved IDs: `Injection_Prevention_Cheat_Sheet, CWE-78, Secure_Application_Development_Cheat_Sheet, CWE-805, DotNet_Security_Cheat_Sheet`. Likely cause under current lexical AND matching: literal AND terms absent from target text: `operating`.
- **directory traversal file path attacks** — Recall@10 0.00; missed `CWE-23, Path_Traversal_Prevention_Cheat_Sheet`. Top retrieved IDs: `CWE-28, CWE-34, CWE-35, CWE-26, CWE-25`. Likely cause under current lexical AND matching: literal AND terms absent from target text: `attacks`.
- **authorization and access control policy** — Recall@10 0.00; missed `Access_Control_Cheat_Sheet`. Top retrieved IDs: `CVE-2026-132090, Authorization_Patterns_Cheat_Sheet, CWE-647, CWE-1192, Authorization_Decisions_And_Output_Handling_Cheat_Sheet`. Likely cause under current lexical AND matching: literal AND terms absent from target text: `and`, `policy`.
- **TLS secure transport configuration** — Recall@10 0.50; missed `Transport_Layer_Protection_Cheat_Sheet`. Top retrieved IDs: `HTTP_Strict_Transport_Security_Cheat_Sheet, Transport_Layer_Security_Cheat_Sheet, Secure_Application_Development_Cheat_Sheet, gRPC_Security_Cheat_Sheet, NoSQL_Security_Cheat_Sheet`. Likely cause under current lexical AND matching: literal AND terms absent from target text: `configuration`, `secure`, `tls`.
- **audit logging without exposing secrets** — Recall@10 0.00; missed `Logging_Cheat_Sheet`. Top retrieved IDs: `CI_CD_Security_Cheat_Sheet, Kubernetes_Security_Cheat_Sheet, Multi_Tenant_Security_Cheat_Sheet, Passkey_Security_Cheat_Sheet`. Likely cause under current lexical AND matching: literal AND terms absent from target text: `exposing`.
- **phishing social engineering technique** — Recall@10 0.00; missed `attack-pattern--a62a8db3-f23a-4d8f-afd6-9dbc77e7813b`. Top retrieved IDs: `attack-pattern--41e4d77a-6275-4976-9e35-785985598519, attack-pattern--defc1257-4db1-4fb3-8ef5-bb77f63146df, Multifactor_Authentication_Cheat_Sheet, Authentication_Cheat_Sheet`. Likely cause under current lexical AND matching: literal AND terms absent from target text: `technique`.
- **PowerShell command execution sub technique** — Recall@10 0.00; missed `attack-pattern--970a3432-3237-47ad-bcca-7d8cbb217736`. Top retrieved IDs: `(no results)`. Likely cause under current lexical AND matching: literal AND terms absent from target text: `sub`, `technique`.
- **remote administration services technique** — Recall@10 0.00; missed `attack-pattern--54a649ff-439a-41a4-9856-8d144a2551ba`. Top retrieved IDs: `(no results)`. Likely cause under current lexical AND matching: literal AND terms absent from target text: `administration`, `technique`.
- **user runs malicious file technique** — Recall@10 0.00; missed `attack-pattern--8c32eb4d-805f-4fc5-bf60-c4d476c131b5`. Top retrieved IDs: `XSS_Filter_Evasion_Cheat_Sheet`. Likely cause under current lexical AND matching: literal AND terms absent from target text: `runs`, `technique`.

Relevant result below rank 5:
- **cross site scripting output encoding** — first relevant rank 7.

## Interpretation and limitations

This is a fixed, manually labeled 40-query baseline, not a representative estimate of all KRONOS use. Lexical AND matching can miss paraphrases when their words do not overlap; frequent terms and lengthy source text can also affect BM25 ordering. Labels identify target records based on their archived titles/content and are traceable in `queries.jsonl` through title, source path, and SHA-256 evidence.

Known absent CVEs are tracked separately as corpus coverage and do not count as retrieval misses. No retrieval changes were made for this benchmark.
