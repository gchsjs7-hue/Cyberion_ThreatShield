# Cyberion ThreatShield — Detection Validation

## Detection 01: Suspicious PowerShell Script Block

### Technique

- ATT&CK: T1059.001 — PowerShell
- Detection file: `detections/sigma/powershell_suspicious_scriptblock.yml`

### Validation Logic

The detection requires:

1. `EventID = 4104`
2. `ScriptBlockText` contains at least one of:
   - `EncodedCommand`
   - `FromBase64String`
   - `Invoke-Expression`
   - `IEX`

### Dataset Results

| Metric | Result |
|---|---:|
| Event ID 4104 events | 3 |
| Detection matches | 1 |
| Match rate | 33.3% |

### Matched Sample

`phish_windows_credentials_powershell_scriptblockLog_4104.evtx`

### Observed Evidence

The matched `ScriptBlockText` contains:

`System.Convert::FromBase64String`

This is consistent with encoded/obfuscated PowerShell content and satisfies the detection condition.

### Data Coverage Observation

For the matched record, the validation output showed missing values for:

- `User`
- `UtcTime`

Therefore, the current validation demonstrates that the detection condition can match available telemetry, but it does not establish complete analyst context for every matching event.

### Current Status

**Validated against available dataset sample; requires broader testing before production deployment.**

### Known Limitations

- Only three Event ID 4104 records were identified in the current CSV.
- The rule uses keyword matching and may produce false positives.
- The rule does not detect all forms of malicious PowerShell.
- Additional benign administrative PowerShell testing is required.

