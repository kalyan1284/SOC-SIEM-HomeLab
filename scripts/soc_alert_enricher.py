#!/usr/bin/env python3
"""
SOC Tier-1 Automated Alert Triage & IOC Enrichment Script
Parses Wazuh JSON alerts, extracts IOCs (IPs, SHA256 hashes), and enriches them
via VirusTotal v3 & AbuseIPDB APIs (includes offline simulation mode).
"""

import argparse
import json
import os
import re
from datetime import datetime, timezone
import urllib.request
import urllib.error


SAMPLE_WAZUH_ALERT = {
    "timestamp": "2026-12-16T14:22:18.412+0000",
    "rule": {
        "id": "100102",
        "level": 14,
        "description": "SOC CRITICAL [T1003.001]: Potential Credential Dumping - Unauthorized Process Accessed LSASS Memory",
        "mitre": {"id": ["T1003.001"], "tactic": ["Credential Access"]}
    },
    "agent": {"id": "001", "name": "WIN-ENDPOINT-01", "ip": "192.168.56.101"},
    "data": {
        "win": {
            "eventdata": {
                "sourceImage": "C:\\Users\\Public\\mimi_test.exe",
                "targetImage": "C:\\Windows\\System32\\lsass.exe",
                "grantedAccess": "0x1010",
                "sourceIp": "185.220.101.45",
                "hashes": "SHA256=44d88612fea8a8f36de82e1278abb02f"
            }
        }
    }
}


def query_virustotal(file_hash: str, api_key: str) -> dict:
    if not api_key:
        return {"source": "VirusTotal (Simulated)", "malicious_detections": 58, "total_engines": 72, "verdict": "MALICIOUS"}
    url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
    req = urllib.request.Request(url, headers={"x-apikey": api_key})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode())
            stats = data["data"]["attributes"]["last_analysis_stats"]
            return {
                "source": "VirusTotal Live API",
                "malicious_detections": stats.get("malicious", 0),
                "total_engines": sum(stats.values()),
                "verdict": "MALICIOUS" if stats.get("malicious", 0) > 3 else "CLEAN"
            }
    except Exception as e:
        return {"source": "VirusTotal API Error", "error": str(e)}


def query_abuseipdb(ip_addr: str, api_key: str) -> dict:
    if not api_key:
        return {"source": "AbuseIPDB (Simulated)", "abuse_confidence_score": 96, "country": "NL", "verdict": "HIGH_RISK"}
    url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip_addr}&maxAgeInDays=90"
    req = urllib.request.Request(url, headers={"Key": api_key, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode())["data"]
            score = data.get("abuseConfidenceScore", 0)
            return {
                "source": "AbuseIPDB Live API",
                "abuse_confidence_score": score,
                "country": data.get("countryCode", "UNKNOWN"),
                "verdict": "HIGH_RISK" if score >= 50 else "LOW_RISK"
            }
    except Exception as e:
        return {"source": "AbuseIPDB API Error", "error": str(e)}


def triage_alert(alert: dict) -> dict:
    raw_str = json.dumps(alert)
    ips = list(set(re.findall(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b", raw_str)))
    hashes = list(set(re.findall(r"\b[a-fA-F0-9]{32,64}\b", raw_str)))

    vt_key = os.getenv("VT_API_KEY", "")
    abuse_key = os.getenv("ABUSEIPDB_API_KEY", "")

    enrichment = {
        "triage_timestamp": datetime.now(timezone.utc).isoformat(),
        "rule_id": alert.get("rule", {}).get("id"),
        "severity_level": alert.get("rule", {}).get("level"),
        "description": alert.get("rule", {}).get("description"),
        "host": alert.get("agent", {}).get("name"),
        "extracted_ips": {ip: query_abuseipdb(ip, abuse_key) for ip in ips if not ip.startswith("192.168.")},
        "extracted_hashes": {h: query_virustotal(h, vt_key) for h in hashes},
        "recommended_action": "ISOLATE_HOST_AND_BLOCK_IOC" if alert.get("rule", {}).get("level", 0) >= 12 else "MONITOR"
    }
    return enrichment


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SOC Alert IOC Enricher")
    parser.add_argument("--sample", action="store_true", help="Run triage on sample Wazuh LSASS alert")
    parser.add_argument("--file", type=str, help="Path to Wazuh alerts.json line file")
    args = parser.parse_args()

    if args.file and os.path.exists(args.file):
        with open(args.file, "r", encoding="utf-8") as f:
            alert_data = json.loads(f.readline())
    else:
        alert_data = SAMPLE_WAZUH_ALERT

    report = triage_alert(alert_data)
    print(json.dumps(report, indent=2))
