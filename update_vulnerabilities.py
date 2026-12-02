#!/usr/bin/env python3
"""Go Safe Academy — Cyber Vulnerabilities (consolidado).

Coleta somente CVEs publicadas nas últimas 24 horas; usa CISA KEV,
NVD API 2.0 com fallback para o feed JSON 2.0 Recent e GitHub Advisories.
Mantém histórico por 365 dias e gera relatório HTML.
"""
import datetime as dt
import gzip
import html
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

UTC = dt.timezone.utc
NOW = dt.datetime.now(UTC)
WINDOW_HOURS = 24
RETENTION_DAYS = 365
TIMEOUT = 60
RETRIES = 3

OUT = Path("data/vulnerabilities.json")
HISTORY = Path("data/vulnerabilities-history.json")
SNAPSHOT = Path("data/cisa-kev-snapshot.json")
REPORT = Path("reports/vulnerabilities.html")

UA = "GoSafeAcademy-CyberVulnerabilities/2.0"
NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_RECENT = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz"
CISA_KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
GHSA_API = "https://api.github.com/advisories"

STACK = {
    "Fortinet": ["fortinet", "fortigate", "fortios", "fortianalyzer"],
    "Palo Alto": ["palo alto", "pan-os", "globalprotect", "cortex xdr"],
    "Microsoft": ["microsoft", "windows server", "active directory", "exchange"],
    "Proxmox": ["proxmox", "pve", "proxmox ve"],
    "VMware": ["vmware", "esxi", "vsphere", "vcenter", "broadcom"],
    "Veeam": ["veeam"],
    "Ubiquiti": ["ubiquiti", "unifi"],
    "Debian/Ubuntu": ["debian", "ubuntu"],
    "Zabbix": ["zabbix"],
    "Grafana": ["grafana"],
    "TrueNAS": ["truenas", "ixsystems"],
    "Docker": ["docker", "containerd"],
}


def parse_date(value):
    if not value:
        return None
    try:
        value = str(value).strip()
        if len(value) == 10:
            parsed = dt.datetime.combine(dt.date.fromisoformat(value), dt.time.min, UTC)
        else:
            parsed = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=UTC)
        return parsed.astimezone(UTC)
    except (ValueError, TypeError, OverflowError):
        return None


def in_last_24h(value):
    parsed = parse_date(value)
    return parsed is not None and NOW - dt.timedelta(hours=WINDOW_HOURS) <= parsed <= NOW


def load_json(path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default


def atomic_text(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(content, encoding="utf-8")
    tmp.replace(path)


def atomic_json(path, value):
    atomic_text(path, json.dumps(value, ensure_ascii=False, indent=2) + "\n")


def http_bytes(url, headers=None, accept="application/json"):
    request_headers = {"User-Agent": UA, "Accept": accept}
    request_headers.update(headers or {})
    req = urllib.request.Request(url, headers=request_headers)
