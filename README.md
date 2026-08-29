# Cyberion ThreatShield

## Overview

Cyberion ThreatShield is a detection-engineering and threat-hunting
project focused on analyzing Windows security telemetry and developing
validated Sigma detection rules mapped to MITRE ATT&CK techniques.

## Project Objectives

- Analyze Windows Event Log telemetry
- Identify suspicious attacker behavior
- Develop Sigma detection rules
- Validate detections against available telemetry
- Map detections to MITRE ATT&CK
- Document detection methodology and limitations

## Dataset

**EVTX-ATTACK-SAMPLES**

Parsed telemetry:

`data/raw/EVTX-ATTACK-SAMPLES/evtx_data.csv`

## Detection Coverage

The project currently contains 7 Sigma detection rules:

| # | Detection | Event ID | ATT&CK |
|---|---|---:|---|
| 1 | Suspicious PowerShell Script Block | 4104 | T1059.001 |
| 2 | Suspicious Process Creation | 1 | T1059 |
| 3 | Suspicious LSASS Process Access | 10 | T1003 |
| 4 | Registry Persistence | 13 | T1547 |
| 5 | Windows Security Event Log Cleared | 1102 | T1070.001 |
| 6 | Suspicious File Hiding via Attrib | 1 | T1564 |
| 7 | PowerShell Policy and Script Block Logging Evasion | 12/13 | T1562.001 |

## Validation

All 7 detection tests passed against the available dataset telemetry.

- Sigma rules: **7**
- Python validation tests: **7**
- Documentation files: **5**
- Detection tests passed: **7/7**
- Sigma YAML parsing: **7/7**
- Python syntax validation: **PASS**

## Project Structure

```text
Cyberion_ThreatShield/
├── data/
│   └── raw/
│       └── EVTX-ATTACK-SAMPLES/
├── detections/
│   └── sigma/
├── documentation/
├── tests/
├── .gitignore
└── README.md
