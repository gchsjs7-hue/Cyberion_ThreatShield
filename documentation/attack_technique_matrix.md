# Cyberion ThreatShield — Initial ATT&CK Technique Matrix

## Purpose

This matrix defines the first five ATT&CK techniques selected for
detection-engineering development based on telemetry represented in the
EVTX-ATTACK-SAMPLES dataset.

| Technique | ATT&CK ID | Dataset Tactic | Evidence Sample |
|---|---|---|---|
| PowerShell | T1059.001 | Execution | babyshark_mimikatz_powershell.evtx |
| Remote Services: RDP | T1021.001 | Lateral Movement / Command and Control | DE_RDP_Tunneling_4624.evtx |
| OS Credential Dumping | T1003 | Credential Access | babyshark_mimikatz_powershell.evtx |
| Clear Windows Event Logs | T1070.001 | Defense Evasion | DE_104_system_log_cleared.evtx |
| Account Discovery | T1087 | Discovery | discovery_local_user_or_group_windows_security_4799_4798.evtx |

## Selection Criteria

The techniques were selected because the dataset contains telemetry samples
whose filenames and tactic classifications directly correspond to these
attack behaviors.

## Detection Engineering Goal

For each technique, the project will later develop:

1. A Sigma detection rule
2. Required telemetry fields
3. ATT&CK mapping
4. Validation evidence
5. False-positive considerations
6. Detection limitations

## Validation Principle

A detection must be validated against available dataset telemetry before
being considered successful. The presence of a technique in the ATT&CK
matrix does not by itself prove that every required field is available in
every event.
