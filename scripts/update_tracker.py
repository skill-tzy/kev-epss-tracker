import csv
import json
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_API_URL = "https://api.first.org/data/v1/epss?cve="
BATCH_SIZE = 50
WIB = timezone(timedelta(hours=7))

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"
LATEST_JSON = DATA_DIR / "latest_kev_epss.json"
LATEST_CSV = DATA_DIR / "latest_kev_epss.csv"
SUMMARY_JSON = DATA_DIR / "latest_summary.json"
HISTORY_CSV = DATA_DIR / "daily_summary.csv"
README_PATH = ROOT / "README.md"
COMMIT_MSG_PATH = Path("/tmp/commit_msg.txt")


def fetch_json(url: str, timeout: int = 30, retries: int = 2) -> dict:
    last_err = None
    for attempt in range(retries + 1):
        try:
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "skill-tzy-kev-epss-tracker/1.0"},
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as err:
            last_err = err
            if attempt < retries:
                time.sleep(1.5 * (attempt + 1))
    raise last_err


def fetch_all_epss(cve_ids: list[str]) -> tuple[dict[str, dict], int]:
    epss_map: dict[str, dict] = {}
    failed_batches = 0

    for i in range(0, len(cve_ids), BATCH_SIZE):
        batch = cve_ids[i : i + BATCH_SIZE]
        url = EPSS_API_URL + ",".join(batch)
        try:
            payload = fetch_json(url, timeout=30, retries=2)
            for item in payload.get("data", []):
                cve = item.get("cve")
                if not cve:
                    continue
                epss_map[cve] = {
                    "epss": float(item["epss"]) if item.get("epss") is not None else None,
                    "percentile": float(item["percentile"]) if item.get("percentile") is not None else None,
                    "epss_date": item.get("date", ""),
                }
        except Exception as err:
            failed_batches += 1
            print(f"[WARN] Batch {i // BATCH_SIZE + 1} gagal: {err}")
        time.sleep(0.25)

    return epss_map, failed_batches


def md_escape(value: str | None) -> str:
    if not value:
        return "-"
    return str(value).replace("|", "\\|").replace("\r", " ").replace("\n", " ").strip()


def fmt_score(val: float | None, as_pct: bool = False) -> str:
    if val is None:
        return "N/A"
    if as_pct:
        return f"{val * 100:.2f}%"
    return f"{val:.5f}"


def load_previous() -> tuple[dict[str, dict], str]:
    if not LATEST_JSON.exists():
        return {}, ""
    raw = json.loads(LATEST_JSON.read_text(encoding="utf-8"))
    prev_map = {row["cve_id"]: row for row in raw.get("items", [])}
    return prev_map, raw.get("catalog_version", "")


def update_daily_history(today_wib: str, row: dict) -> None:
    fieldnames = [
        "date_wib",
        "catalog_version",
        "total_kev",
        "new_cves",
        "epss_changed",
        "ransomware_known",
        "high_epss_ge_0_5",
    ]
    rows: list[dict] = []
    if HISTORY_CSV.exists():
        with HISTORY_CSV.open("r", encoding="utf-8", newline="") as f:
            rows = [r for r in csv.DictReader(f) if r.get("date_wib") != today_wib]
    rows.append(row)
    with HISTORY_CSV.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def render_readme(
    updated_wib: str,
    catalog_version: str,
    date_released: str,
    items: list[dict],
    new_cves: list[str],
    epss_changed: int,
) -> str:
    ransomware_count = sum(1 for x in items if x["known_ransomware"] == "Known")
    high_epss = sum(1 for x in items if (x["epss"] or 0.0) >= 0.5)

    newest = sorted(items, key=lambda x: (x["date_added"], x["epss"] or -1.0, x["cve_id"]), reverse=True)[:10]
    top_epss = sorted(items, key=lambda x: (x["epss"] or -1.0, x["percentile"] or -1.0, x["cve_id"]), reverse=True)[:10]

    newest_rows = "\n".join(
        f"| `{x['cve_id']}` | {md_escape(x['vendor'])} / {md_escape(x['product'])} | {x['date_added']} | {fmt_score(x['epss'])} | {fmt_score(x['percentile'], True)} | {x['known_ransomware']} |"
        for x in newest
    )
    top_rows = "\n".join(
        f"| `{x['cve_id']}` | {md_escape(x['vendor'])} / {md_escape(x['product'])} | {fmt_score(x['epss'])} | {fmt_score(x['percentile'], True)} | {x['known_ransomware']} | {x['date_added']} |"
        for x in top_epss
    )

    return f"""# CISA KEV & EPSS Daily Tracker

Automated daily snapshot combining the [CISA Known Exploited Vulnerabilities (KEV)](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) catalog with [FIRST EPSS](https://www.first.org/epss/) exploitation probability scores.

> Last updated: **{updated_wib} WIB** | KEV Catalog Version: `{catalog_version}` (released `{date_released}`)

## Snapshot Summary

| Metric | Value |
| --- | --- |
| Total KEV CVEs | **{len(items)}** |
| New KEV CVEs (vs previous run) | **{len(new_cves)}** |
| EPSS Score Changes (>= 0.0001) | **{epss_changed}** |
| Known Ransomware Campaign Use | **{ransomware_count}** |
| High EPSS (>= 0.50) | **{high_epss}** |

## 10 Most Recently Added KEV Entries

| CVE ID | Vendor / Product | Date Added | EPSS | Percentile | Ransomware |
| --- | --- | --- | --- | --- | --- |
{newest_rows}

## Top 10 Highest EPSS in KEV

| CVE ID | Vendor / Product | EPSS | Percentile | Ransomware | Date Added |
| --- | --- | --- | --- | --- | --- |
{top_rows}

## Output Files

- `data/latest_kev_epss.json` — full enriched KEV + EPSS snapshot
- `data/latest_kev_epss.csv` — tabular dataset ready for Pandas/Colab analysis
- `data/daily_summary.csv` — daily tracking metrics over time
- `data/latest_summary.json` — lightweight feed consumed by my GitHub profile README
"""


def main() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    now_wib = datetime.now(WIB)
    today_wib = now_wib.strftime("%Y-%m-%d")
    updated_wib = now_wib.strftime("%Y-%m-%d %H:%M")

    is_initial = not LATEST_JSON.exists()
    prev_map, prev_catalog_version = load_previous()

    kev_payload = fetch_json(CISA_KEV_URL, timeout=45, retries=2)
    catalog_version = kev_payload.get("catalogVersion", "")
    date_released = kev_payload.get("dateReleased", "")
    vulns = kev_payload.get("vulnerabilities", [])

    cve_ids = sorted({v["cveID"] for v in vulns if v.get("cveID")})
    epss_map, failed_batches = fetch_all_epss(cve_ids)

    items: list[dict] = []
    new_cves: list[str] = []
    epss_changed = 0

    for v in sorted(vulns, key=lambda x: x.get("cveID", "")):
        cve_id = v.get("cveID")
        if not cve_id:
            continue

        prev = prev_map.get(cve_id)
        if prev is None:
            new_cves.append(cve_id)

        if cve_id in epss_map:
            epss_info = epss_map[cve_id]
        elif prev is not None:
            epss_info = {
                "epss": prev.get("epss"),
                "percentile": prev.get("percentile"),
                "epss_date": prev.get("epss_date", ""),
            }
        else:
            epss_info = {"epss": None, "percentile": None, "epss_date": ""}

        if prev is not None:
            old_epss = prev.get("epss")
            new_epss = epss_info["epss"]
            if (old_epss is None) != (new_epss is None):
                epss_changed += 1
            elif old_epss is not None and new_epss is not None and abs(new_epss - old_epss) >= 0.0001:
                epss_changed += 1

        items.append(
            {
                "cve_id": cve_id,
                "vendor": v.get("vendorProject", ""),
                "product": v.get("product", ""),
                "name": v.get("vulnerabilityName", ""),
                "date_added": v.get("dateAdded", ""),
                "due_date": v.get("dueDate", ""),
                "known_ransomware": v.get("knownRansomwareCampaignUse", "Unknown"),
                "epss": round(epss_info["epss"], 5) if epss_info["epss"] is not None else None,
                "percentile": round(epss_info["percentile"], 5) if epss_info["percentile"] is not None else None,
                "epss_date": epss_info["epss_date"],
            }
        )

    catalog_changed = catalog_version != prev_catalog_version
    has_meaningful_diff = is_initial or bool(new_cves) or epss_changed > 0 or catalog_changed

    if not has_meaningful_diff and README_PATH.exists():
        print("Tidak ada perubahan KEV maupun EPSS. Skip update agar commit tetap bersih.")
        COMMIT_MSG_PATH.write_text("", encoding="utf-8")
        return

    latest_payload = {
        "updated_wib": updated_wib,
        "catalog_version": catalog_version,
        "date_released": date_released,
        "total_kev": len(items),
        "failed_epss_batches": failed_batches,
        "items": items,
    }
    LATEST_JSON.write_text(json.dumps(latest_payload, indent=2), encoding="utf-8")

    csv_fields = [
        "cve_id",
        "vendor",
        "product",
        "name",
        "date_added",
        "due_date",
        "known_ransomware",
        "epss",
        "percentile",
        "epss_date",
    ]
    with LATEST_CSV.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=csv_fields)
        writer.writeheader()
        for row in items:
            out = dict(row)
            out["epss"] = "" if out["epss"] is None else f"{out['epss']:.5f}"
            out["percentile"] = "" if out["percentile"] is None else f"{out['percentile']:.5f}"
            writer.writerow(out)

    newest_5 = sorted(items, key=lambda x: (x["date_added"], x["epss"] or -1.0, x["cve_id"]), reverse=True)[:5]
    summary_payload = {
        "updated_wib": updated_wib,
        "catalog_version": catalog_version,
        "total_kev": len(items),
        "new_cves_count": len(new_cves),
        "epss_changed_count": epss_changed,
        "latest_5": newest_5,
    }
    SUMMARY_JSON.write_text(json.dumps(summary_payload, indent=2), encoding="utf-8")

    update_daily_history(
        today_wib,
        {
            "date_wib": today_wib,
            "catalog_version": catalog_version,
            "total_kev": len(items),
            "new_cves": len(new_cves),
            "epss_changed": epss_changed,
            "ransomware_known": sum(1 for x in items if x["known_ransomware"] == "Known"),
            "high_epss_ge_0_5": sum(1 for x in items if (x["epss"] or 0.0) >= 0.5),
        },
    )

    README_PATH.write_text(
        render_readme(updated_wib, catalog_version, date_released, items, new_cves, epss_changed),
        encoding="utf-8",
    )

    if is_initial:
        msg = f"feat(data): initial CISA KEV & EPSS snapshot ({len(items)} CVEs)"
    elif new_cves and epss_changed:
        msg = f"data(intel): add {len(new_cves)} new KEV CVE(s) and update {epss_changed} EPSS score(s)"
    elif new_cves:
        msg = f"data(kev): add {len(new_cves)} new exploited CVE(s)"
    elif epss_changed:
        msg = f"data(epss): refresh {epss_changed} score(s) across CISA KEV catalog"
    else:
        msg = f"data(kev): sync catalog version {catalog_version}"

    COMMIT_MSG_PATH.write_text(msg, encoding="utf-8")
    print(f"[OK] {msg}")


if __name__ == "__main__":
    main()
