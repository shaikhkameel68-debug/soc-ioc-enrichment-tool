# SOC L1 Automated IOC Enrichment & Triage Tool (Python)

A lightweight **Python automation tool** built for **SOC Level 1 Analysts** to speed up alert triage. It takes a list of defanged IOCs (IPs, Domains, SHA-256 hashes), checks them automatically using **VirusTotal** and **AbuseIPDB APIs**, and generates ready-to-use **CSV** and **Markdown** triage reports.

## Why I Built This
During SOC L1 triage, manually checking multiple IPs, domains, and file hashes on different websites takes too much time. This script automates the enrichment step, respects free API rate limits, and gives a clear risk verdict (`HIGH - MALICIOUS`, `MEDIUM - SUSPICIOUS`, or `LOW - CLEAN`).

## Key Features
- **Auto Refang & Defang:** Safely reads defanged IOCs (like `93[.]152[.]209[.]36`) and outputs defanged reports.
- **Multi-Source Enrichment:** Queries **VirusTotal API v3** (IP, Domain, SHA-256) and **AbuseIPDB API v2** (IP reputation & country).
- **Automated Verdict Logic:** Classifies each IOC based on detection counts and abuse confidence scores.
- **Secure API Handling:** Uses `.env` and `.gitignore` so API keys are never hardcoded or exposed.
- **Auto Reporting:** Generates both `enriched_report.csv` (for Excel/SIEM) and `triage_report.md` (for SOC tickets).

## Sample Run (Using Real IOCs from My Phishing & PCAP Labs)
![Terminal Output](screenshots/01_terminal_output.png)

| Type | IOC (Defanged) | VirusTotal | AbuseIPDB | Verdict |
| :--- | :--- | :--- | :--- | :--- |
| SHA256 | `a4ed850661caafd4b9ec1eefc798e315f96bdc2bb5ff12914752ad280082e909` | 8/73 | - | **HIGH - MALICIOUS** |
| DOMAIN | `kkn40hari[.]acssn[.]com[.]ng` | 0/92 | - | **LOW - CLEAN** |
| IP | `93[.]152[.]209[.]36` | 9/92 | 0% | **HIGH - MALICIOUS** |
| IP | `8[.]8[.]8[.]8` | 0/92 | 0% | **LOW - CLEAN** |

> **Analyst Note:** The phishing sender domain (`kkn40hari[.]acssn[.]com[.]ng`) returned `0/92` on VirusTotal, showing why SOC analysts should never rely on a single threat intel source and must combine API checks with email header and authentication analysis.

## How to Run
1. Clone the repository:
   ```bash
   git clone [https://github.com/shaikhkameel68-debug/soc-ioc-enrichment-tool.git](https://github.com/shaikhkameel68-debug/soc-ioc-enrichment-tool.git)
   cd soc-ioc-enrichment-tool
