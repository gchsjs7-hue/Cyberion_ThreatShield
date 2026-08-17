# Cyberion ThreatShield — Data Dictionary

## Purpose

This document defines the telemetry fields used for detection engineering
and threat hunting in the EVTX-ATTACK-SAMPLES dataset.

---

## 1. Common Event Fields

| Field | Purpose |
|---|---|
| Channel | Windows event log channel |
| Computer | Host that generated the event |
| EVTX_FileName | Source EVTX sample |
| EVTX_Tactic | ATT&CK tactic associated with the sample |
| EventID | Windows event identifier |
| EventRecordID | Unique record identifier within the log |
| ProviderName | Windows event provider |
| UtcTime / SystemTime | Event timestamp |

---

## 2. Windows Security / Authentication

| Field | Purpose |
|---|---|
| AuthenticationPackageName | Authentication mechanism |
| LogonType | Type of Windows logon |
| LogonProcessName | Process responsible for logon |
| SubjectUserName | Account initiating the action |
| SubjectDomainName | Domain of initiating account |
| TargetUserName | Target account |
| TargetDomainName | Target account domain |
| IpAddress / SourceIp | Source IP associated with authentication |
| IpPort / SourcePort | Source port |
| WorkstationName | Workstation associated with the event |

---

## 3. Sysmon / Process Telemetry

| Field | Purpose |
|---|---|
| ProcessId / ProcessID | Process identifier |
| ProcessName | Process executable |
| Image | Full executable image path |
| ParentImage | Parent process image |
| ParentProcessId | Parent process identifier |
| CommandLine | Process command line |
| ProcessGuid | Sysmon process GUID |
| ParentProcessGuid | Sysmon parent process GUID |
| User | User associated with process |
| IntegrityLevel | Process integrity level |
| Hashes | File/process hashes |
| CurrentDirectory | Process working directory |
| UtcTime | Event timestamp |

---

## 4. PowerShell-related Telemetry

| Field | Purpose |
|---|---|
| ScriptBlockText | PowerShell script content |
| CommandLine | PowerShell command line |
| Path | Script or executable path |
| User | User associated with execution |
| ProcessId | Process identifier |
| ProcessName | Process executable |
| ParentImage | Parent process |
| UtcTime | Event timestamp |
| EventID | Event identifier |

---

## Detection Engineering Relevance

The fields above can support detection logic involving:

- Authentication activity
- Process execution
- Parent-child process relationships
- Command-line activity
- PowerShell execution
- Source/destination network information
- User and host attribution
- File hashes

All detections must be validated against available telemetry rather than
assuming that a field exists in every event.
