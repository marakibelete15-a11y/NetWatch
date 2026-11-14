<!-- Purpose: Proactive threat hunting queries and searches for Wazuh Dashboard. Runs on: Wazuh Dashboard / Indexer. -->
# NetWatch Proactive Threat Hunting Queries (FR-6.1 - FR-6.4)

These queries can be saved in Wazuh Dashboard (Discover) to enable analysts to proactively hunt across historical log data.

## 1. Query: Historical Search for Specific Malicious IP
Search across all indices for past connections from an IoC:
```json
{
  "query": {
    "bool": {
      "should": [
        { "term": { "data.srcip": "198.51.100.10" } },
        { "term": { "data.src_ip": "198.51.100.10" } },
        { "term": { "data.dstip": "198.51.100.10" } }
      ],
      "minimum_should_match": 1
    }
  }
}
```

## 2. Query: Unusual Lateral Movement (FR-6.2)
Identifies successful logins where source IP is another internal endpoint workstation:
```text
rule.groups: "authentication_success" AND NOT data.srcip: "192.168.1.1" AND data.srcip: 192.168.1.*
```

## 3. Query: Watchlisted Offender Reconnaissance (FR-6.3)
Correlates all activity matching MITRE ATT&CK T1046 (Network Service Discovery) or T1110 (Brute Force):
```text
rule.mitre.id: ("T1046" OR "T1110")
```
