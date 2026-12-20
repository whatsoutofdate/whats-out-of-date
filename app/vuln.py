"""CVE matching for an exact installed version.

NVD      - CVEs whose affected-version ranges contain this CPE (the app's vendor:product:version)
OSV.dev  - same idea for packages published to an ecosystem (PyPI, npm, Go ...)
CISA KEV - which of those are known to be exploited in the wild
EPSS     - probability of exploitation in the next 30 days
"""
import json
import os
import threading
import time
from urllib.parse import quote

import requests

from .sources import UA
from .util import vnorm

NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
SEV_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "": 0, "UNKNOWN": 0}

_nvd_lock = threading.Lock()
_nvd_last = [0.0]


def _nvd_get(url, api_key):
    """NVD allows 5 requests / 30 s without a key, 50 with one."""
    gap = 0.7 if api_key else 6.5
    with _nvd_lock:
        for attempt in range(3):
            wait = gap - (time.time() - _nvd_last[0])
            if wait > 0:
                time.sleep(wait)
            r = requests.get(url, headers={**UA, **({"apiKey": api_key} if api_key else {})}, timeout=60)
            _nvd_last[0] = time.time()
            if r.status_code in (403, 429, 503) and attempt < 2:
                time.sleep(30)
                continue
            r.raise_for_status()
            return r.json()


def _nvd_metric(metrics: dict):
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if entries:
            e = next((x for x in entries if x.get("type") == "Primary"), entries[0])
            data = e.get("cvssData", {})
            sev = data.get("baseSeverity") or e.get("baseSeverity") or ""
            return data.get("baseScore"), sev.upper()
    return None, ""


def nvd_lookup(cpe_template: str, version: str, api_key: str = "") -> list:
    cpe = cpe_template.replace("{version}", vnorm(version))
    data = _nvd_get(f"{NVD}?cpeName={quote(cpe, safe=':*')}&isVulnerable", api_key)
    out = []
    for v in data.get("vulnerabilities", []):
        cve = v["cve"]
        if cve.get("vulnStatus") == "Rejected":
            continue
        score, sev = _nvd_metric(cve.get("metrics", {}))
        desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
        out.append({"cve_id": cve["id"], "severity": sev, "score": score, "summary": desc[:600],
                    "published": cve.get("published", "")[:10], "source": "nvd",
                    "url": f"https://nvd.nist.gov/vuln/detail/{cve['id']}",
                    "kev": 1 if cve.get("cisaExploitAdd") else 0, "kev_date": cve.get("cisaExploitAdd", "")})
    return out


def osv_lookup(spec: dict, version: str) -> list:
    r = requests.post("https://api.osv.dev/v1/query", headers=UA, timeout=30, json={
        "package": {"name": spec["name"], "ecosystem": spec["ecosystem"]}, "version": vnorm(version)})
    r.raise_for_status()
    out = []
    for v in r.json().get("vulns", []):
        cve = next((a for a in v.get("aliases", []) if a.startswith("CVE-")), v["id"])
        sev = str((v.get("database_specific") or {}).get("severity", "")).upper().replace("MODERATE", "MEDIUM")
        out.append({"cve_id": cve, "severity": sev, "score": None,
                    "summary": (v.get("summary") or v.get("details") or "")[:600],
                    "published": v.get("published", "")[:10], "source": "osv",
                    "url": f"https://osv.dev/vulnerability/{v['id']}", "kev": 0, "kev_date": ""})
    return out


def lookup(cve_cfg: list, version: str, api_key: str = "") -> list:
    """Run every configured source and merge by CVE id (NVD's scoring wins)."""
    merged = {}
    for src in cve_cfg:
        found = nvd_lookup(src["nvd"], version, api_key) if "nvd" in src else osv_lookup(src["osv"], version)
        for f in found:
            old = merged.get(f["cve_id"])
            if old is None or (f["source"] == "nvd" and old["source"] != "nvd"):
                if old and not f["severity"]:
                    f["severity"], f["score"] = old["severity"], old["score"]
                merged[f["cve_id"]] = f
            elif not old["severity"] and f["severity"]:
                old["severity"] = f["severity"]
    return list(merged.values())


def source_label(cve_cfg: list) -> str:
    parts = []
    for src in cve_cfg or []:
        if "nvd" in src:
            parts.append("NVD " + ":".join(src["nvd"].split(":")[3:5]))
        else:
            parts.append(f"OSV {src['osv']['ecosystem']}/{src['osv']['name']}")
    return ", ".join(parts)


def load_kev(data_dir: str) -> dict:
    """CISA Known Exploited Vulnerabilities, cached on disk for 12 hours."""
    path = os.path.join(data_dir, "kev.json")
    fresh = os.path.exists(path) and time.time() - os.path.getmtime(path) < 12 * 3600
    if not fresh:
        try:
            r = requests.get(KEV, headers=UA, timeout=60)
            r.raise_for_status()
            with open(path, "w") as f:
                f.write(r.text)
        except Exception:
            if not os.path.exists(path):
                return {}
    try:
        with open(path) as f:
            return {v["cveID"]: v for v in json.load(f).get("vulnerabilities", [])}
    except Exception:
        return {}


def epss_scores(cve_ids: list) -> dict:
    out = {}
    ids = [c for c in cve_ids if c.startswith("CVE-")]
    for i in range(0, len(ids), 80):
        try:
            r = requests.get("https://api.first.org/data/v1/epss", params={"cve": ",".join(ids[i:i + 80])},
                             headers=UA, timeout=30)
            r.raise_for_status()
            for row in r.json().get("data", []):
                out[row["cve"]] = float(row["epss"])
        except Exception:
            pass  # EPSS is a nice-to-have; never fail a check over it
    return out


def nvd_cpe_search(keyword: str, api_key: str = "") -> list:
    """Help the user find the right vendor:product for a new item."""
    data = _nvd_get(f"https://services.nvd.nist.gov/rest/json/cpes/2.0?keywordSearch={quote(keyword)}"
                    f"&resultsPerPage=200", api_key)
    seen = {}
    for p in data.get("products", []):
        parts = p["cpe"]["cpeName"].split(":")
        key = ":".join(parts[2:5])
        seen[key] = seen.get(key, 0) + 1
    return [{"cpe": f"cpe:2.3:{k}:{{version}}:*:*:*:*:*:*:*", "entries": n}
            for k, n in sorted(seen.items(), key=lambda kv: -kv[1])]
