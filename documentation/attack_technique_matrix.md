# Cyberion ThreatShield — ATT&CK Technique Matrix

## Purpose

This matrix maps the detection rules developed in Cyberion ThreatShield
to relevant MITRE ATT&CK techniques based on telemetry represented in
the EVTX-ATTACK-SAMPLES dataset.

| Detection | Technique | ATT&CK ID | Tactic | Evidence |
|---|---|---|---|---|
| Suspicious PowerShell Script Block | PowerShell | T1059.001 | Execution | Event ID 4104 |
| Suspicious Process Creation | Command and Scripting / Process Execution | T1059 | Execution | Event ID 1 |
| Suspicious LSASS Process Access | OS Credential Dumping | T1003 | Credential Access | Event ID 10 |
| Registry Persistence | Boot or Logon Autostart Execution | T1547 | Persistence | Event ID 13 |
| Windows Security Event Log Cleared | Clear Windows Event Logs | T1070.001 | Defense Evasion | Event ID 1102 |
| Suspicious File Hiding via Attrib | Hide Artifacts | T1564 | Defense Evasion | Event ID 1 |
| PowerShell Policy and Script Block Logging Evasion | Impair Defenses | T1562.001 | Defense Evasion | Event IDs 12/13 |

## Selection Criteria

The techniques were selected because the dataset contains telemetry
representing the corresponding attack behaviors and provides sufficient
fields for detection development and validation.

## Detection Engineering Goal

For each mapped technique, the project provides:

1. A Sigma detection rule
2. Required telemetry fields
3. ATT&CK mapping
4. Validation evidence
5. False-positive considerations
6. Detection limitations

## Validation Principle

A detection must be validated against available dataset telemetry before
being considered successful. The presence of a technique in the ATT&CK
matrix does not by itself prove that every required field is available
in every event.
