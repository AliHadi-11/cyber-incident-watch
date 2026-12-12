"""Build a static, non-sensitive snapshot from curated records and fixed public URLs."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timezone
from email.utils import parsedate_to_datetime
import json
from pathlib import Path
import re
from urllib.parse import urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
CERT = "www.cert.cyber.gouv.fr"
HIBP = "haveibeenpwned.com"
SOURCES = (
    ("CERT-FR alerts", f"https://{CERT}/alerte/feed/", "rss"),
    ("CERT-FR advisories", f"https://{CERT}/avis/feed/", "rss"),
    ("Have I Been Pwned", f"https://{HIBP}/api/v3/breaches?IncludeUnverified=false", "catalog"),
)
MAX_BYTES = 8_000_000
MAX_ITEMS = 32
UA = "CyberIncidentWatch/1.0 (public security information dashboard)"
CERT_PATH = re.compile(r"/(?:alerte|avis)/[A-Za-z0-9-]+/?$")
CATALOG_NAME = re.compile(r"[A-Za-z0-9_-]{1,100}$")
RISK_FLAGS = ("IsFabricated", "IsSensitive", "IsRetired", "IsSpamList", "IsStealerLog", "IsMalware")
DATA_CLASSES = {
    "Email addresses", "Names", "Phone numbers", "Physical addresses",
    "Usernames", "Passwords", "Dates of birth", "IP addresses",
}


def safe_host(url, hosts):
    p = urlsplit(url)
    return p.scheme == "https" and p.netloc.lower() in hosts and not p.username and not p.password


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise ValueError("Unexpected source redirect")


def download(url):
    opener = build_opener(NoRedirect)
    with opener.open(Request(url, headers={"User-Agent": UA, "Accept": "application/json, application/rss+xml, application/xml"}), timeout=18) as response:
        raw = response.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("Oversized feed")
    return raw


def cleaned(value):
    return " ".join(value.split()).strip()[:200] if isinstance(value, str) else ""


def day(s):
    if not isinstance(s, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", s):
        return None
    try:
        return date.fromisoformat(s).isoformat()
    except ValueError:
        return None


def rss_day(s):
    try:
        stamp = parsedate_to_datetime(s)
        return stamp.astimezone(timezone.utc).date().isoformat() if stamp.tzinfo else stamp.date().isoformat()
    except (TypeError, ValueError, AttributeError):
        return None


def parse_rss(raw, source):
    # Require UTF-8 and reject declarations before invoking the XML parser.
    xml = raw.decode("utf-8-sig")
    if re.search(r"<!\s*(?:DOCTYPE|ENTITY)\b", xml, re.I):
        raise ValueError("Unexpected XML declaration")
    channel = ET.fromstring(xml).find("channel")
    if channel is None:
        raise ValueError("Unexpected RSS format")
    rows = []
    for el in channel.findall("item"):
        title = cleaned(el.findtext("title"))
        url = (el.findtext("link") or "").strip()
        if not title or not safe_host(url, {CERT, "cert.cyber.gouv.fr", "www.cert.ssi.gouv.fr", "cert.ssi.gouv.fr"}):
            continue
        p = urlsplit(url)
        if not CERT_PATH.fullmatch(p.path):
            continue
        url = urlunsplit(("https", CERT, p.path.rstrip("/") + "/", "", ""))
        rows.append({"title": title, "url": url, "publishedDate": rss_day(el.findtext("pubDate")),
                     "type": "advisory", "source": source})
    if not rows:
        raise ValueError("No valid RSS records")
    return sorted(rows, key=lambda x: x["publishedDate"] or "", reverse=True)[:MAX_ITEMS]


def parse_catalog(raw, source):
    payload = json.loads(raw)
    if not isinstance(payload, list) or not payload:
        raise ValueError("Unexpected breach catalog format")
    rows = []
    for record in payload:
        if not isinstance(record, dict) or record.get("IsVerified") is not True:
            continue
        if record.get("IsFraud") is True or any(record.get(flag) is not False for flag in RISK_FLAGS):
            continue
        name, title = record.get("Name"), cleaned(record.get("Title"))
        incident = day(record.get("BreachDate"))
        indexed = record.get("AddedDate")
        indexed = day(indexed[:10]) if isinstance(indexed, str) else None
        if not title or not cleaned(record.get("Domain")) or not incident or not indexed or not isinstance(name, str) or not CATALOG_NAME.fullmatch(name):
            continue
        classes = record.get("DataClasses")
        classes = sorted(DATA_CLASSES.intersection(x for x in classes if isinstance(x, str))) if isinstance(classes, list) else []
        row = {
            "type": "catalog", "title": title, "incidentDate": incident, "indexedDate": indexed,
            "source": source, "url": f"https://{HIBP}/breach/{name}",
        }
        if classes:
            row["impact"] = "Cataloged data categories: " + ", ".join(classes) + "."
        rows.append(row)
    if not rows:
        raise ValueError("No eligible public catalog records")
    return sorted(rows, key=lambda x: (x["indexedDate"], x["incidentDate"]), reverse=True)[:MAX_ITEMS]


def load_source(source):
    name, url, kind = source
    try:
        raw = download(url)
        rows = parse_rss(raw, name) if kind == "rss" else parse_catalog(raw, name)
        print(f"{name}: {len(rows)} records")
        return {"name": name, "ok": True}, rows
    except (OSError, ValueError, ET.ParseError) as error:
        print(f"{name}: unavailable ({type(error).__name__})")
        return {"name": name, "ok": False}, []


def build(offline=False):
    curated = json.loads((ROOT / "data/incidents.json").read_text(encoding="utf-8"))
    for row in curated:
        if row["type"] != "incident" or urlsplit(row["url"]).scheme != "https":
            raise ValueError("Invalid curated record")
    curated.sort(key=lambda row: row["incidentDate"] or "", reverse=True)
    if offline:
        return {"lastChecked": None, "feeds": [], "records": curated}
    with ThreadPoolExecutor(max_workers=len(SOURCES)) as pool:
        results = list(pool.map(load_source, SOURCES))
    feeds = [status for status, _ in results]
    if not any(feed["ok"] for feed in feeds):
        raise SystemExit("All sources failed. No snapshot written; keep the bundled or previously published site.")
    by_url = {row["url"]: row for _, rows in results for row in rows}
    recent = sorted(by_url.values(), key=lambda r: r.get("indexedDate") or r.get("publishedDate") or "", reverse=True)
    return {
        "lastChecked": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "feeds": feeds,
        "records": curated + recent,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--offline", action="store_true", help="Generate the bundled curated snapshot without network")
    parser.add_argument("--output", type=Path, default=ROOT / "data/snapshot.js")
    args = parser.parse_args()
    data = build(args.offline)
    args.output.write_text("window.CYBER_WATCH_DATA = " + json.dumps(data, indent=2, ensure_ascii=True) + ";\n", encoding="utf-8")
