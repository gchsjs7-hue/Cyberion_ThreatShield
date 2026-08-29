# Cyberion ThreatShield — Detection Validation

## Purpose

This document records the validation results of the Sigma detection
rules developed for the Cyberion ThreatShield project.

All detections were tested against the parsed
EVTX-ATTACK-SAMPLES telemetry dataset:

`data/raw/EVTX-ATTACK-SAMPLES/evtx_data.csv`

---

## Detection 01: Suspicious PowerShell Script Block

### Technique

- ATT&CK: T1059.001 — PowerShell
- Detection file: `detections/sigma/powershell_suspicious_scriptblock.yml`
- Test file: `tests/test_powershell_detection.py`

### Validation Result

| Metric | Result |
|---|---:|
| Event ID | 4104 |
| Total events | 3 |
| Detection matches | 1 |
| Result | PASS |

### Status

**Validated against available dataset telemetry.**

### Limitations

- Only three Event ID 4104 records were identified.
- Keyword matching may produce false positives.
- Additional benign PowerShell testing is recommended.

---

## Detection 02: Suspicious Process Creation

### Technique

- ATT&CK: T1059 / Execution
- Detection file: `detections/sigma/suspicious_process_creation.yml`
- Test file: `tests/test_process_creation_detection.py`

### Validation Result

| Metric | Result |
|---|---:|
| Event ID | 1 |
| Total events | 843 |
| Detection matches | 170 |
| Result | PASS |

### Status

**Validated against available dataset telemetry.**

---

## Detection 03: Suspicious LSASS Process Access

### Technique

- ATT&CK: T1003 — OS Credential Dumping
- Detection file: `detections/sigma/credential_access_lsass.yml`
- Test file: `tests/test_lsass_detection.py`

### Validation Result

| Metric | Result |
|---|---:|
| Event ID | 10 |
| LSASS access events | 26 |
| Result | PASS |

### Status

**Validated against available dataset telemetry.**

### Evidence

The validation dataset contains process access events targeting:

`C:\Windows\system32\lsass.exe`

Examples include PowerShell, procdump, PPLdump, rundll32,
and other processes accessing LSASS.

---

## Detection 04: Registry Persistence

### Technique

- ATT&CK: T1547 — Boot or Logon Autostart Execution
- Detection file: `detections/sigma/persistence_registry.yml`
- Test file: `tests/test_persistence_detection.py`

### Validation Result

| Metric | Result |
|---|---:|
| Event ID | 13 |
| Total events | 162 |
| Detection matches | 7 |
| Result | PASS |

### Status

**Validated against available dataset telemetry.**

### Evidence

Matched registry persistence activity included Run keys,
Image File Execution Options, Silent Process Exit,
and Winlogon Shell locations.

---

## Detection 05: Windows Security Event Log Cleared

### Technique

- ATT&CK: T1070.001 — Clear Windows Event Logs
- Detection file: `detections/sigma/security_log_cleared.yml`
- Test file: `tests/test_log_clearing_detection.py`

### Validation Result

| Metric | Result |
|---|---:|
| Event ID | 1102 |
| Total events | 21 |
| Detection matches | 21 |
| Result | PASS |

### Status

**Validated against available dataset telemetry.**

### Evidence

Event ID 1102 records were associated with the Windows
Security event log and Microsoft-Windows-Eventlog provider.

---

## Detection 06: Suspicious File Hiding via Attrib

### Technique

- ATT&CK: T1564 — Hide Artifacts
- Detection file: `detections/sigma/file_hiding_attrib.yml`
- Test file: `tests/test_file_hiding_detection.py`

### Validation Result

| Metric | Result |
|---|---:|
| Event ID | 1 |
| Total events | 843 |
| Detection matches | 1 |
| Result | PASS |

### Evidence

The matched process was:

`C:\Windows\System32\attrib.exe`

with command:

`attrib +h nbtscan.exe`

### Status

**Validated against available dataset telemetry.**

---

## Detection 07: PowerShell Policy and Script Block Logging Evasion

### Technique

- ATT&CK: T1562.001 — Impair Defenses
- Detection file: `detections/sigma/powershell_policy_evasion.yml`
- Test file: `tests/test_powershell_policy_evasion.py`

### Validation Result

| Metric | Result |
|---|---:|
| Event IDs | 12 / 13 |
| Total events | 242 |
| Detection matches | 3 |
| Result | PASS |

### Status

**Validated against available dataset telemetry.**

### Evidence

The dataset contains registry modification activity associated
with PowerShell execution policy and Script Block Logging changes.

---

# Overall Validation Summary

| # | Detection | Result |
|---|---|---|
| 01 | Suspicious PowerShell Script Block | PASS |
| 02 | Suspicious Process Creation | PASS |
| 03 | Suspicious LSASS Process Access | PASS |
| 04 | Registry Persistence | PASS |
| 05 | Windows Security Event Log Cleared | PASS |
| 06 | Suspicious File Hiding via Attrib | PASS |
| 07 | PowerShell Policy and Script Block Logging Evasion | PASS |

## Overall Result

**7/7 detection tests passed successfully.**

The detection library has been validated against the available
EVTX-ATTACK-SAMPLES telemetry.

## Validation Limitations

- Validation is limited to the available dataset.
- Detection match counts represent the current telemetry corpus.
- Successful dataset matching does not guarantee production readiness.
- Broader benign and adversarial testing is recommended before deployment.
