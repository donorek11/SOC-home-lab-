# 🔍 Incident Report 01: Active Directory Discovery & Encoded PowerShell Execution

## 1. Executive Summary
During a simulated post-exploitation scenario on workstation `PC01` (`192.168.135.30`), a standard domain user account executed native Windows Living-off-the-Land (LotL) binaries to enumerate Active Directory accounts and privileged groups, followed by an obfuscated PowerShell command (`-EncodedCommand`). Both behaviors were successfully captured via Sysmon (`Event ID 1`) and detected in Splunk with automated MITRE ATT&CK enrichment and inline Base64/UTF-16LE payload decoding.

---

## 2. MITRE ATT&CK Mapping
| Tactic | Technique ID | Technique Name |
| :--- | :--- | :--- |
| **Discovery** | `T1087.002` | Account Discovery: Domain Account |
| **Discovery** | `T1069.002` | Permission Groups Discovery: Domain Groups |
| **Execution** | `T1059.001` | Command and Scripting Interpreter: PowerShell |

---

## 3. Attack Simulation Steps
From an unprivileged command prompt (`cmd.exe`) on `PC01`, the following reconnaissance and execution commands were run:

```cmd
whoami /all
net user /domain
net group "Domain Admins" /domain
powershell.exe -EncodedCommand dwBoAG8AYQBtAGkA
```

### Key Telemetry Observations
* **Child Process Behavior (`net.exe` -> `net1.exe`):** Executing `net user /domain` spawned `C:\Windows\System32\net.exe`, which immediately invoked `C:\Windows\System32\net1.exe` as a child process to perform the actual domain query. Detection logic must cover both binaries to prevent evasion via direct `net1.exe` execution.
* **Payload Encoding (`UTF-16LE` + `Base64`):** PowerShell's `-EncodedCommand` expects UTF-16LE byte encoding prior to Base64 conversion (`dwBoAG8AYQBtAGkA` decodes to `whoami`).

---

## 4. Detection Rules (SPL)

### A. Active Directory Discovery (`Severity: Medium`)
```spl
index=sysmon EventCode=1 (Image="*\\net.exe" OR Image="*\\net1.exe" OR Image="*\\whoami.exe" OR Image="*\\nltest.exe") (CommandLine="*/domain*" OR CommandLine="*/all*")
| eval mitre_tactic="Discovery", mitre_technique_id="T1087.002", mitre_technique_name="Account Discovery: Domain Account"
| table _time, host, User, ParentImage, Image, CommandLine, mitre_tactic, mitre_technique_id
| sort - _time
```

![Active Directory Discovery Detection](../images/01-ad-discovery-splunk.png)

### B. Encoded PowerShell with Inline Decoding (`Severity: High`)
```spl
index=sysmon EventCode=1 (Image="*\\powershell.exe" OR Image="*\\pwsh.exe") (CommandLine="*-enc*" OR CommandLine="*-e *" OR CommandLine="*-EncodedCommand*")
| rex field=CommandLine "(?i)-(?:e|en|enc|encodedcommand)\s+['\"]?(?<encoded_payload>[A-Za-z0-9+/=]+)"
| eval decoded_raw = base64decode(encoded_payload)
| eval decoded_clean = replace(decoded_raw, "\x00", "")
| eval mitre_tactic="Execution", mitre_technique_id="T1059.001", mitre_technique_name="Command and Scripting Interpreter: PowerShell"
| table _time, host, User, ParentImage, CommandLine, decoded_clean, mitre_tactic, mitre_technique_id
| sort - _time
```

![Encoded PowerShell Detection](../images/01-discovery-powershell-splunk.png)

---

## 5. False Positives & Remediation Recommendations
* **Tuning / False Positives:** Domain enumeration tools (`net.exe`, `whoami.exe`) can be triggered legitimately by IT administrators or login scripts. In production, exclude known administrative service accounts and baseline scheduled GPO scripts.
* **Mitigation:**
  1. Enforce **PowerShell Constrained Language Mode (CLM)** via AppLocker or WDAC to restrict arbitrary .NET/Win32 API execution.
  2. Enable **PowerShell Script Block Logging (`Event ID 4104`)** to capture the fully deobfuscated script body even when nested encoding is used.
  3. Restrict standard user permissions to query sensitive AD attributes where feasible and monitor `ParentImage` anomalies (e.g., Office apps spawning `cmd.exe` or `powershell.exe`).
