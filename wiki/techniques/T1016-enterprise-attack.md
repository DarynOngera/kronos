---
page_type: "source_record"
entity_type: "technique"
title: "System Network Configuration Discovery"
source: "mitre-attack"
doc_id: "attack-pattern--707399d6-ab3e-4963-9315-d9d3818cd6a0"
domain: "enterprise-attack"
source_records: [{"doc_id": "attack-pattern--707399d6-ab3e-4963-9315-d9d3818cd6a0", "source": "mitre-attack", "source_path": "staging/attack/20261220T031457Z/attack-stix-data-20.1/enterprise-attack/enterprise-attack.json", "source_sha256": "539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5", "source_version": "20.1", "collected_at": "2026-12-20T03:15:41.141074+00:00", "original_urls": []}]
related_ids: []
related_pages: []
status: "current"
trust: "original-source-facts"
---
# System Network Configuration Discovery

## Source facts

- **Record ID:** `attack-pattern--707399d6-ab3e-4963-9315-d9d3818cd6a0`
- **Source:** `mitre-attack`
- **Source version:** `20.1`
- **Collected snapshot:** `20261220T031457Z` (2026-12-20T03:15:41.141074+00:00)
- **Domain:** `"enterprise-attack"`
- **Tactics:** `["discovery"]`
- **External Ids:** `["T1016"]`
- **Archived source file:** [staging/attack/20261220T031457Z/attack-stix-data-20.1/enterprise-attack/enterprise-attack.json](../../archive/staging/attack/20261220T031457Z/attack-stix-data-20.1/enterprise-attack/enterprise-attack.json)

**Original source URL:** not captured in the normalized record.

### Normalized source text (verbatim)

> Adversaries may look for details about the network configuration and settings, such as IP and/or MAC addresses, of systems they access or through information discovery of remote systems. Several operating system administration utilities exist that can be used to gather this information. Examples include [Arp](https://attack.mitre.org/software/S0099), [ipconfig](https://attack.mitre.org/software/S0100)/[ifconfig](https://attack.mitre.org/software/S0101), [nbtstat](https://attack.mitre.org/software/S0102), and [route](https://attack.mitre.org/software/S0103). Adversaries may also leverage a [Network Device CLI](https://attack.mitre.org/techniques/T1059/008) on network devices to gather information about configurations and settings, such as IP addresses of configured interfaces and static/dynamic routes (e.g. <code>show ip route</code>, <code>show ip interface</code>).(Citation: US-CERT-TA18-106A)(Citation: Mandiant APT41 Global Intrusion ) On ESXi, adversaries may leverage esxcli to gather network configuration information. For example, the command `esxcli network nic list` will retrieve the MAC address, while `esxcli network ip interface ipv4 get` will retrieve the local IPv4 address.(Citation: Trellix Rnasomhouse 2024) Adversaries may use the information from [System Network Configuration Discovery](https://attack.mitre.org/techniques/T1016) during automated discovery to shape follow-on behaviors, including determining certain access within the target network and what actions to do next. ['ESXi', 'Linux', 'macOS', 'Network Devices', 'Windows']

## Model synthesis

No generated synthesis is merged into this source-record page. See separately cited concept or analysis pages.

## Inferences

None added to this source-record page.

## Unverified claims

None added to this source-record page.

## Related pages

No resolved cross-reference is recorded yet.
