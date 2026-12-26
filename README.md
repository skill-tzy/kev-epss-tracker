# CISA KEV & EPSS Daily Tracker

Automated daily snapshot combining the [CISA Known Exploited Vulnerabilities (KEV)](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) catalog with [FIRST EPSS](https://www.first.org/epss/) exploitation probability scores.

> Last updated: **2026-12-27 01:30 WIB** | KEV Catalog Version: `2026.12.23` (released `2026-12-23T17:48:01.4745Z`)

## Snapshot Summary

| Metric | Value |
| --- | --- |
| Total KEV CVEs | **1867** |
| New KEV CVEs (vs previous run) | **0** |
| EPSS Score Changes (>= 0.0001) | **257** |
| Known Ransomware Campaign Use | **366** |
| High EPSS (>= 0.50) | **984** |

## 10 Most Recently Added KEV Entries

| CVE ID | Vendor / Product | Date Added | EPSS | Percentile | Ransomware |
| --- | --- | --- | --- | --- | --- |
| `CVE-2026-125615` | Six Apart / Movable Type | 2026-12-23 | 0.82460 | 99.67% | Unknown |
| `CVE-2026-156441` | Quantum / CatDV | 2026-12-23 | 0.01624 | 77.57% | Unknown |
| `CVE-2026-144980` | Six Apart / Movable Type | 2026-12-23 | 0.01298 | 72.07% | Unknown |
| `CVE-2026-156442` | Quantum / CatDV | 2026-12-23 | 0.01143 | 68.48% | Unknown |
| `CVE-2026-138442` | ServiceNow / ServiceNow AI Platform | 2026-12-22 | 0.03327 | 89.30% | Unknown |
| `CVE-2026-145459` | Apple / iOS and iPadOS | 2026-12-22 | 0.01835 | 80.19% | Unknown |
| `CVE-2026-146859` | Mitel / MiCollab | 2026-12-18 | 0.05560 | 93.27% | Unknown |
| `CVE-2026-146888` | Mitel / MiCollab | 2026-12-18 | 0.03843 | 90.72% | Unknown |
| `CVE-2026-152079` | Acronis / Acronis Backup | 2026-12-18 | 0.03171 | 88.77% | Unknown |
| `CVE-2026-155112` | Mitel / MiCollab | 2026-12-18 | 0.03128 | 88.61% | Unknown |

## Top 10 Highest EPSS in KEV

| CVE ID | Vendor / Product | EPSS | Percentile | Ransomware | Date Added |
| --- | --- | --- | --- | --- | --- |
| `CVE-2024-3400` | Palo Alto Networks / PAN-OS | 0.99999 | 100.00% | Known | 2024-04-12 |
| `CVE-2024-21887` | Ivanti / Connect Secure and Policy Secure | 0.99999 | 100.00% | Known | 2024-01-10 |
| `CVE-2021-44228` | Apache / Log4j2 | 0.99999 | 100.00% | Known | 2021-12-10 |
| `CVE-2020-5902` | F5 / BIG-IP | 0.99999 | 100.00% | Known | 2021-11-03 |
| `CVE-2026-109619` | PHP Group / PHP | 0.99999 | 100.00% | Unknown | 2026-10-26 |
| `CVE-2026-109618` | PHP Group / PHP | 0.99999 | 100.00% | Unknown | 2026-10-26 |
| `CVE-2024-21893` | Ivanti / Connect Secure, Policy Secure, and Neurons | 0.99999 | 100.00% | Known | 2024-01-31 |
| `CVE-2019-0708` | Microsoft / Remote Desktop Services | 0.99999 | 100.00% | Known | 2021-11-03 |
| `CVE-2023-44487` | IETF / HTTP/2 | 0.99999 | 100.00% | Unknown | 2023-10-10 |
| `CVE-2023-35078` | Ivanti / Endpoint Manager Mobile (EPMM) | 0.99999 | 100.00% | Known | 2023-07-25 |

## Output Files

- `data/latest_kev_epss.json` — full enriched KEV + EPSS snapshot
- `data/latest_kev_epss.csv` — tabular dataset ready for Pandas/Colab analysis
- `data/daily_summary.csv` — daily tracking metrics over time
- `data/latest_summary.json` — lightweight feed consumed by my GitHub profile README
