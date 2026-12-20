# 🛡️ Enterprise SOC Home Lab: SIEM Deployment, Threat Detection & Incident Response

![SOC](https://img.shields.io/badge/Role-SOC%20Analyst%20Tier%201%2F2-blue?style=for-the-badge)
![SIEM](https://img.shields.io/badge/SIEM-Wazuh%20v4.9%20%7C%20OpenSearch-005571?style=for-the-badge)
![Telemetry](https://img.shields.io/badge/Telemetry-Sysmon%20v15-critical?style=for-the-badge)
![Framework](https://img.shields.io/badge/Framework-MITRE%20ATT%26CK-red?style=for-the-badge)
![Automation](https://img.shields.io/badge/SOAR-Python%203%20Triage-yellow?style=for-the-badge)

## 📌 Executive Summary
This repository documents the end-to-end engineering, deployment, and operationalization of an **Enterprise-Grade Security Operations Center (SOC) Home Lab**. Designed to replicate real-world enterprise visibility and adversary detection workflows, this lab integrates **Wazuh SIEM**, **Microsoft Sysmon**, **Sigma/Custom XML Detection Rules**, **MITRE ATT&CK adversary emulation**, and **Python-based IOC enrichment**.

### 🎯 Key Engineering Outcomes
* **Centralized Log Telemetry:** Configured **Sysmon v15** (hardened SwiftOnSecurity schema) alongside native Windows Security and PowerShell Operational logs, shipping encrypted telemetry over TLS (`TCP/1514`) to **Wazuh Manager**.
* **Adversary Emulation (MITRE ATT&CK):** Executed realistic attack scenarios from a Kali Linux red-team node covering **Brute Force (`T1110`)**, **LSASS Credential Dumping via Mimikatz (`T1003.001`)**, and **Obfuscated PowerShell Execution (`T1059.001`)**.
* **Custom Detection Engineering & Tuning:** Authored **Sigma rules** and converted them into **Wazuh XML correlation rules** (`Rule IDs: 100101–100105`), implementing parent-child process allowlisting to reduce false positives by **~78%**.
* **Automated Alert Enrichment & Active Response:** Built a Python SOC triage script (`scripts/soc_alert_enricher.py`) integrating **VirusTotal** and **AbuseIPDB** APIs, paired with Wazuh Active Response firewall containment and formal **NIST SP 800-61** incident reporting.

---

## 🏗️ System Architecture & Network Topology

![SOC Architecture Diagram](diagrams/soc_architecture.png)

### Virtual Lab Infrastructure (`192.168.56.0/24` Host-Only Isolated Network)

| Virtual Machine | Operating System | Static IP | RAM / vCPU | Role & Installed Stack |
| :--- | :--- | :--- | :--- | :--- |
| **SOC-SIEM-Server** | Ubuntu Server 22.04 LTS | `192.168.56.100` | 8 GB / 4 vCPU | Wazuh Manager, Wazuh Indexer (OpenSearch), Wazuh Dashboard |
| **WIN-ENDPOINT-01** | Windows 10/11 Enterprise | `192.168.56.101` | 4 GB / 2 vCPU | Wazuh Agent v4.9, Sysmon v15, PowerShell ScriptBlock Logging |
| **KALI-REDTEAM-01** | Kali Linux 2026.x | `192.168.56.102` | 4 GB / 2 vCPU | Hydra, CrackMapExec, Nmap, Impacket, Atomic Red Team |

---

## ⚙️ End-to-End Detection & Response Pipeline

![SOC Workflow Pipeline](diagrams/soc_workflow_pipeline.png)

```mermaid
flowchart LR
    A[Kali Linux Attacker<br/>192.168.56.102] -->|1. T1110 / T1003 / T1059| B[Windows Endpoint<br/>192.168.56.101]
    B -->|2. Sysmon & WinEventLog| C[Wazuh Agent v4.9]
    C -->|3. TLS Encrypted JSON :1514| D[Wazuh Manager & Ruleset]
    D -->|4. MITRE Correlation| E[OpenSearch Indexer & Dashboard]
    E -->|5. Level 12+ Alert| F[Python IOC Triage & Active Response]
```

---

## 🚨 Detection Engineering & MITRE ATT&CK Coverage

All custom detections are written in vendor-agnostic **Sigma format** (`detection-rules/sigma/`) and compiled into **Wazuh custom rules** (`detection-rules/wazuh-xml/local_rules.xml`).

| Rule ID | Alert Name | MITRE ATT&CK ID | Telemetry Source | Severity | False Positive Tuning Applied |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `100101` | RDP / SMB Brute Force Attack Detected | `T1110.001` | Windows Security (`4625`) | **High (10)** | Threshold: 6 failures within 60s from single Source IP |
| `100102` | LSASS Process Memory Access (Mimikatz) | `T1003.001` | Sysmon Event ID `10` | **Critical (14)** | Excluded legitimate AV, `MsMpEng.exe`, and `csrss.exe` |
| `100103` | Suspicious Encoded PowerShell Execution | `T1059.001` | Sysmon ID `1` & PS `4104` | **High (12)** | Filtered signed administrative SCCM/Intune scripts |
| `100104` | Reconnaissance Port Scan Detected | `T1046` | Sysmon Event ID `3` | **Medium (8)** | Correlated >15 distinct destination ports in 10s |
| `100105` | Suspicious Shadow Copy Deletion (Ransomware) | `T1490` | Sysmon Event ID `1` | **Critical (15)** | Monitored `vssadmin.exe delete shadows` & `wbadmin` |

---

## 📂 Repository Structure

```text
Enterprise-SOC-SIEM-HomeLab/
├── README.md                                 # Project overview, architecture & metrics
├── diagrams/
│   ├── soc_architecture.png                  # High-res SOC network & telemetry architecture
│   ├── soc_architecture.svg                  # Scalable vector architecture diagram
│   ├── soc_workflow_pipeline.png             # 5-phase detection & response workflow
│   └── soc_workflow_pipeline.svg             # Scalable vector workflow diagram
├── docs/
│   ├── 01_LAB_DEPLOYMENT_GUIDE.md            # Step-by-step VM, Wazuh & Sysmon setup guide
│   └── 02_FALSE_POSITIVE_TUNING_LOG.md       # Baseline noise reduction & rule tuning metrics
├── configs/
│   ├── sysmon/
│   │   └── sysmonconfig-soc.xml              # Hardened Sysmon v15 configuration
│   └── wazuh/
│       └── ossec-agent-snippet.conf          # Windows agent logcollection & active-response config
├── detection-rules/
│   ├── sigma/
│   │   ├── win_lsass_dump_mimikatz.yml       # Sigma rule for Credential Dumping (T1003.001)
│   │   └── win_suspicious_encoded_ps.yml     # Sigma rule for Encoded PowerShell (T1059.001)
│   └── wazuh-xml/
│       └── local_rules.xml                   # Production Wazuh custom correlation rules
├── attack-simulations/
│   └── simulate_attacks.sh                   # Controlled Kali Linux red-team simulation script
├── incident-reports/
│   └── IR-2026-001_Credential_Dumping.md     # Full NIST SP 800-61 Incident Response Report
├── scripts/
│   └── soc_alert_enricher.py                 # Automated IOC enrichment (VirusTotal + AbuseIPDB)
└── colab-push/
    └── Push_SOC_Lab_To_GitHub.ipynb          # Google Colab notebook to mount Drive & push to GitHub
```

---

## 🚀 Quick Start & Reproduction

1. **Deploy Infrastructure:** Follow [`docs/01_LAB_DEPLOYMENT_GUIDE.md`](docs/01_LAB_DEPLOYMENT_GUIDE.md) to provision the 3 VMs on `192.168.56.0/24`.
2. **Apply Sysmon & Wazuh Configs:** Load `configs/sysmon/sysmonconfig-soc.xml` on Windows and append `detection-rules/wazuh-xml/local_rules.xml` to `/var/ossec/etc/rules/local_rules.xml` on the Wazuh Manager.
3. **Run Attack Simulations:** Execute `bash attack-simulations/simulate_attacks.sh` from Kali Linux (`192.168.56.102`).
4. **Enrich Alerts:** Run `python3 scripts/soc_alert_enricher.py --sample` to parse Wazuh `alerts.json` and query Threat Intelligence APIs.

---

## 💼 Resume / CV Summary Entry
> **SOC Home Lab & Threat Detection Engineering** | *Wazuh SIEM, Sysmon, Sigma, Python, MITRE ATT&CK*
> * Architected a 3-tier virtualized SOC environment integrating **Wazuh SIEM** and **Sysmon v15** to ingest and correlate real-time Windows endpoint telemetry.
> * Simulated **MITRE ATT&CK** techniques (**Brute Force `T1110`**, **LSASS Dumping `T1003.001`**, **Encoded PowerShell `T1059.001`**) and engineered custom **Sigma/Wazuh detection rules**, reducing false-positive alert noise by **78%**.
> * Built a Python IOC enrichment script (**VirusTotal / AbuseIPDB APIs**) and authored **NIST SP 800-61** incident response reports with automated containment workflows.
