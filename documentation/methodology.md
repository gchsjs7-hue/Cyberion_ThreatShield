# Cyberion ThreatShield — Methodology

## Project Role
Detection Engineer / Threat Hunter

## Project Objective
Build and validate a documented detection library and threat-hunting methodology using publicly available security telemetry.

## Dataset
EVTX-ATTACK-SAMPLES was selected as the primary telemetry dataset.
The dataset contains Windows Event Log (EVTX) samples representing
realistic attack and defensive-evasion activity.

The parsed telemetry was consolidated into:

data/raw/EVTX-ATTACK-SAMPLES/evtx_data.csv

The dataset is used for detection development, threat hunting,
validation, and evidence-based analysis.

## Log Sources
The project primarily analyzes Windows security telemetry, including:

- Sysmon Event ID 1 — Process Creation
- Sysmon Event ID 10 — Process Access
- Sysmon Event ID 12 — Registry Object Added/Deleted
- Sysmon Event ID 13 — Registry Value Set
- Windows Security Event ID 1102 — Security Event Log Cleared
- PowerShell Script Block Logging Event ID 4104

These events are mapped to relevant MITRE ATT&CK techniques
and used as evidence for detection validation.

## Detection Format
Sigma

## Attack Framework
MITRE ATT&CK

## Analysis Tools
Python
Pandas
Jupyter Notebook
Git
Sigma / pySigma

## Evidence Standard
All detection and investigation conclusions must be supported by specific log evidence.
