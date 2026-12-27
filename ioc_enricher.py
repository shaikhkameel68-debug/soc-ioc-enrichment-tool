import csv
import os
import time
import requests
from dotenv import load_dotenv

load_dotenv()

VT_API_KEY = os.getenv("VT_API_KEY")
ABUSE_API_KEY = os.getenv("ABUSEIPDB_API_KEY")

VT_HEADERS = {"x-apikey": VT_API_KEY} if VT_API_KEY else {}
ABUSE_HEADERS = {"Key": ABUSE_API_KEY, "Accept": "application/json"} if ABUSE_API_KEY else {}


def refang(ioc: str) -> str:
    """Convert defanged IOCs (e.g., 1[.]2[.]3[.]4) back to normal format for API lookups."""
    return ioc.strip().replace("[.]", ".").replace("hxxps://", "https://").replace("hxxp://", "http://")


def defang(ioc: str) -> str:
    """Make IOCs safe for reports."""
    return ioc.replace(".", "[.]").replace("https://", "hxxps://").replace("http://", "hxxp://")


def check_virustotal(ioc_type: str, value: str) -> dict:
    if not VT_API_KEY:
        return {"vt_malicious": "N/A", "vt_total": "N/A"}

    endpoints = {
        "ip": f"https://www.virustotal.com/api/v3/ip_addresses/{value}",
        "domain": f"https://www.virustotal.com/api/v3/domains/{value}",
        "sha256": f"https://www.virustotal.com/api/v3/files/{value}",
    }
    url = endpoints.get(ioc_type)
    if not url:
        return {"vt_malicious": "N/A", "vt_total": "N/A"}

    try:
        r = requests.get(url, headers=VT_HEADERS, timeout=15)
        if r.status_code == 200:
            stats = r.json()["data"]["attributes"]["last_analysis_stats"]
            malicious = stats.get("malicious", 0)
            total = sum(stats.values())
            return {"vt_malicious": malicious, "vt_total": total}
        elif r.status_code == 404:
            return {"vt_malicious": 0, "vt_total": 0}
        else:
            return {"vt_malicious": f"Err({r.status_code})", "vt_total": "-"}
    except Exception:
        return {"vt_malicious": "Error", "vt_total": "-"}


def check_abuseipdb(ip: str) -> dict:
    if not ABUSE_API_KEY:
        return {"abuse_score": "N/A", "country": "N/A"}

    url = "https://api.abuseipdb.com/api/v2/check"
    params = {"ipAddress": ip, "maxAgeInDays": 90}
    try:
        r = requests.get(url, headers=ABUSE_HEADERS, params=params, timeout=15)
        if r.status_code == 200:
            data = r.json()["data"]
            return {
                "abuse_score": data.get("abuseConfidenceScore", 0),
                "country": data.get("countryCode", "N/A"),
            }
        return {"abuse_score": f"Err({r.status_code})", "country": "-"}
    except Exception:
        return {"abuse_score": "Error", "country": "-"}


def get_verdict(vt_mal, abuse_score) -> str:
    vt_num = vt_mal if isinstance(vt_mal, int) else 0
    abuse_num = abuse_score if isinstance(abuse_score, int) else 0

    if vt_num >= 3 or abuse_num >= 50:
        return "HIGH - MALICIOUS"
    elif vt_num >= 1 or abuse_num >= 15:
        return "MEDIUM - SUSPICIOUS"
    return "LOW - CLEAN"


def main():
    input_file = "sample_iocs.csv"
    output_csv = "enriched_report.csv"
    output_md = "triage_report.md"

    results = []
    print("\n[+] Starting SOC L1 Automated IOC Enrichment...\n")

    with open(input_file, mode="r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for idx, row in enumerate(reader, start=1):
            ioc_type = row["indicator_type"].strip().lower()
            raw_value = row["indicator_value"].strip()
            clean_value = refang(raw_value)

            print(f"[{idx}] Checking {ioc_type.upper()}: {raw_value}")
            vt_res = check_virustotal(ioc_type, clean_value)

            abuse_res = {"abuse_score": "-", "country": "-"}
            if ioc_type == "ip":
                abuse_res = check_abuseipdb(clean_value)

            verdict = get_verdict(vt_res["vt_malicious"], abuse_res["abuse_score"])
            vt_summary = f"{vt_res['vt_malicious']}/{vt_res['vt_total']}"

            print(f"    -> VT: {vt_summary} | AbuseIPDB: {abuse_res['abuse_score']}% | Verdict: {verdict}")

            results.append({
                "Type": ioc_type.upper(),
                "IOC (Defanged)": defang(clean_value),
                "VirusTotal": vt_summary,
                "AbuseIPDB Score": f"{abuse_res['abuse_score']}%" if abuse_res["abuse_score"] != "-" else "-",
                "Country": abuse_res["country"],
                "Verdict": verdict,
            })

            # Respect VirusTotal free API rate limit (4 requests/min)
            time.sleep(16)

    # Save CSV Report
    with open(output_csv, mode="w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=results[0].keys())
        writer.writeheader()
        writer.writerows(results)

    # Save Markdown Triage Report
    with open(output_md, mode="w", encoding="utf-8") as f:
        f.write("# Automated SOC L1 IOC Triage Report\n\n")
        f.write("| Type | IOC (Defanged) | VirusTotal | AbuseIPDB Score | Country | Verdict |\n")
        f.write("| :--- | :--- | :--- | :--- | :--- | :--- |\n")
        for r in results:
            f.write(f"| {r['Type']} | `{r['IOC (Defanged)']}` | {r['VirusTotal']} | {r['AbuseIPDB Score']} | {r['Country']} | **{r['Verdict']}** |\n")

    print(f"\n[✓] Done! Reports saved to: {output_csv} and {output_md}\n")


if __name__ == "__main__":
    main()
