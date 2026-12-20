# 🛠️ Step-by-Step SOC Home Lab Deployment Guide

## 1. Network Architecture Setup (VirtualBox / VMware)
Create an isolated **Host-Only Network** (`vboxnet0` / `VMnet1`) to safely contain malware/attack simulations:
* **Subnet:** `192.168.56.0/24`
* **Gateway:** `192.168.56.1`
* **DHCP:** Disabled (Static IP assignment enforced for predictable SIEM correlation)

---

## 2. Wazuh SIEM Server Installation (Ubuntu 22.04 - `192.168.56.100`)
```bash
# Update system packages
sudo apt update && sudo apt upgrade -y

# Download and run the official Wazuh all-in-one installer
curl -sO https://packages.wazuh.com/4.9/wazuh-install.sh
sudo bash ./wazuh-install.sh -a

# Retrieve generated admin credentials
sudo tar -O -xvf wazuh-install-files.tar wazuh-install-files/wazuh-passwords.txt
```
Access the Wazuh Dashboard via `https://192.168.56.100`.

---

## 3. Windows Endpoint Telemetry Configuration (`192.168.56.101`)

### A. Install Sysmon v15 with Hardened Configuration
Run PowerShell as **Administrator**:
```powershell
# Download Sysinternals Sysmon
Invoke-WebRequest -Uri "https://download.sysinternals.com/files/Sysmon.zip" -OutFile "C:\Temp\Sysmon.zip"
Expand-Archive -Path "C:\Temp\Sysmon.zip" -DestinationPath "C:\Temp\Sysmon" -Force

# Install Sysmon using the custom SOC XML schema
C:\Temp\Sysmon\Sysmon64.exe -accepteula -i C:\Temp\sysmonconfig-soc.xml
```

### B. Enable PowerShell ScriptBlock Logging (Event ID 4104)
```powershell
New-Item -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -Force
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -Name "EnableScriptBlockLogging" -Value 1
```

### C. Deploy Wazuh Agent & Restart Service
```powershell
Invoke-WebRequest -Uri "https://packages.wazuh.com/4.x/windows/wazuh-agent-4.9.0-1.msi" -OutFile "C:\Temp\wazuh-agent.msi"
msiexec.exe /i "C:\Temp\wazuh-agent.msi" /q WAZUH_MANAGER="192.168.56.100" WAZUH_AGENT_NAME="WIN-ENDPOINT-01"
NET START WazuhSvc
```

---

## 4. Deploy Custom Detection Rules on Wazuh Manager
Copy `detection-rules/wazuh-xml/local_rules.xml` into `/var/ossec/etc/rules/local_rules.xml` on the Ubuntu SIEM server and validate syntax:
```bash
sudo /var/ossec/bin/wazuh-logtest
sudo systemctl restart wazuh-manager
```
