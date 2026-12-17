# 🔍 Incident Report 04: Active Directory Privilege Escalation & Account Manipulation

## 1. Executive Summary
Under an *Assume Breach* model where an adversary obtained Domain Admin credentials, a simulation was executed directly on Domain Controller `DC01` (`lab.local`) to establish a backdoor domain account (`svc_backup_tmp`) and elevate its privileges to the `Domain Admins` security group. Both actions were captured by Windows Security Auditing (`Event ID 4720` and `Event ID 4728`) in XML format and correlated in Splunk using `rex` field extraction and conditional `case()` mapping to MITRE ATT&CK.

---

## 2. MITRE ATT&CK Mapping
| Tactic | Technique ID | Technique Name |
| :--- | :--- | :--- |
| **Persistence** | `T1136.002` | Create Account: Domain Account |
| **Privilege Escalation / Persistence** | `T1098` | Account Manipulation |

---

## 3. Attack Simulation Steps
From an elevated `cmd.exe` session (`LAB\Administrator`) on `DC01`, the following commands were executed:

```cmd
net user "svc_backup_tmp" "HasloLab123!" /add /domain
net group "Domain Admins" "svc_backup_tmp" /add /domain
```

### Key Telemetry Observations
* **Event ID 4720 (`User Account Created`):** Logged the actor (`SubjectUserName: Administrator`) creating the new domain account (`TargetUserName: svc_backup_tmp`).
* **Event ID 4728 (`Added to Global Group`):** Logged the addition of the newly created account's Distinguished Name (`MemberName: CN=svc_backup_tmp,CN=Users,DC=lab,DC=local`) into the `Domain Admins` global security group (`TargetUserName: Domain Admins`).
* **Privilege Boundaries:** Executing the initial `net user /add /domain` command from a standard, non-elevated user account failed with `Access is denied`, confirming Active Directory RBAC enforcement.

---

## 4. Detection Rule (SPL)

```spl
index=wineventlog host=DC01* (EventCode=4720 OR EventCode=4728 OR EventCode=4732)
| rex field=_raw "<Data Name="SubjectUserName">(?<actor>[^<]+)</Data>"
| rex field=_raw "<Data Name="TargetUserName">(?<target_name>[^<]+)</Data>"
| rex field=_raw "<Data Name="MemberName">(?<member_dn>[^<]+)</Data>"
| eval action=case(EventCode=4720, "User Account Created", EventCode=4728, "Added to Global Group", EventCode=4732, "Added to Local Group")
| eval mitre_technique_id=case(EventCode=4720, "T1136.002", 1=1, "T1098")
| eval mitre_tactic=case(EventCode=4720, "Persistence", 1=1, "Privilege Escalation / Persistence")
| table _time, host, EventCode, action, actor, target_name, member_dn, mitre_tactic, mitre_technique_id
| sort - _time
```

![AD Privilege Escalation Detection Results](../images/04-ad-privilege-escalation-splunk.png)

---

## 5. False Positives & Remediation Recommendations
* **Tuning / False Positives:** Routine IT onboarding and administrative provisioning trigger `Event ID 4720` and group modification events. To reduce noise in production, correlate these alerts against approved ITSM change tickets, restrict the `4728`/`4732` filter specifically to Tier-0/privileged groups (`Domain Admins`, `Enterprise Admins`, `Administrators`, `Schema Admins`), or alert on account creation occurring outside business hours.
* **Mitigation:**
  1. Implement the **Tiered Administration Model** in Active Directory so Domain Admin accounts cannot log on to lower-tier workstations.
  2. Enforce **Just-In-Time (JIT)** / Privileged Access Management (PAM) for sensitive group memberships instead of standing Domain Admin privileges.
  3. Clean up the simulated account after testing:
     ```cmd
     net group "Domain Admins" "svc_backup_tmp" /delete /domain
     net user "svc_backup_tmp" /delete /domain
     ```
