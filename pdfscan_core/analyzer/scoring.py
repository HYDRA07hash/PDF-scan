from typing import List, Dict, Tuple, Optional
from pdfscan_core.analyzer.signatures import DANGEROUS_KEYWORDS

def run_engines(
    keywords: List[str],
    js_blocks: List[str],
    urls: List[Dict],
    ips: List[str],
    exploits: List[Dict],
    obfuscation: List[str],
    objects: Dict,
    metadata: Dict,
    entropy_findings: Optional[List[Dict]] = None,
    xref_anomalies: Optional[List[str]] = None
) -> List[Dict]:
    """
    Simulates the verdicts of various inspection engines:
      - PDFID: Checks for dangerous and suspicious keywords
      - pdf-parser: Checks JS blocks and stream counts
      - Obfuscation Scan: Flags JS obfuscation features
      - Exploit Scanner: Matches CVE patterns
      - IOC Scanner: Flags malicious URLs/IPs
      - Metadata Check: Checks for author metadata
      - Structure Check: Checks for encryption, high object counts, or xref anomalies
      - Entropy Analyzer: Flags high entropy streams
      - Heuristic Engine: Aggregates indicators to form a final verdict
    """
    dangerous_kws = [k for k in keywords if k in DANGEROUS_KEYWORDS]
    results = []

    # 1. PDFID Engine
    if dangerous_kws:
        results.append({
            "engine": "PDFID",
            "verdict": f"{len(dangerous_kws)} dangerous keyword(s): {', '.join(dangerous_kws[:3])}",
            "flag": "danger"
        })
    elif keywords:
        results.append({
            "engine": "PDFID",
            "verdict": f"{len(keywords)} suspicious keyword(s) found",
            "flag": "warn"
        })
    else:
        results.append({
            "engine": "PDFID",
            "verdict": "No suspicious keywords",
            "flag": "good"
        })

    # 2. pdf-parser Engine
    if js_blocks:
        results.append({
            "engine": "pdf-parser",
            "verdict": f"{len(js_blocks)} JavaScript block(s) extracted",
            "flag": "danger"
        })
    elif objects.get("streams", 0) > 20:
        results.append({
            "engine": "pdf-parser",
            "verdict": "High stream count — possible packing",
            "flag": "warn"
        })
    else:
        results.append({
            "engine": "pdf-parser",
            "verdict": "Normal object/stream structure",
            "flag": "good"
        })

    # 3. Obfuscation Scan Engine
    if obfuscation:
        results.append({
            "engine": "Obfuscation Scan",
            "verdict": f"Obfuscation: {', '.join(obfuscation[:2])}",
            "flag": "danger"
        })
    elif js_blocks:
        results.append({
            "engine": "Obfuscation Scan",
            "verdict": "JS found, no heavy obfuscation",
            "flag": "warn"
        })
    else:
        results.append({
            "engine": "Obfuscation Scan",
            "verdict": "No obfuscation patterns detected",
            "flag": "good"
        })

    # 4. Exploit Scanner Engine
    if exploits:
        results.append({
            "engine": "Exploit Scanner",
            "verdict": f"Exploit signature: {exploits[0]['cve']}",
            "flag": "danger"
        })
    else:
        results.append({
            "engine": "Exploit Scanner",
            "verdict": "No known exploit signatures",
            "flag": "good"
        })

    # 5. IOC Scanner Engine
    danger_urls = [u for u in urls if u["risk"] == "danger"]
    if danger_urls or ips:
        results.append({
            "engine": "IOC Scanner",
            "verdict": f"{len(danger_urls)} suspicious URL(s), {len(ips)} IP(s)",
            "flag": "danger" if danger_urls else "warn"
        })
    elif urls:
        results.append({
            "engine": "IOC Scanner",
            "verdict": f"{len(urls)} URL(s) found (unverified)",
            "flag": "warn"
        })
    else:
        results.append({
            "engine": "IOC Scanner",
            "verdict": "No IOCs detected",
            "flag": "good"
        })

    # 6. Metadata Check Engine
    author = metadata.get("Author", "")
    if not author:
        results.append({
            "engine": "Metadata Check",
            "verdict": "Missing author metadata (suspicious)",
            "flag": "warn"
        })
    else:
        results.append({
            "engine": "Metadata Check",
            "verdict": f"Author: {author[:30]}",
            "flag": "good"
        })

    # 7. Structure Check Engine
    if xref_anomalies:
        results.append({
            "engine": "Structure Check",
            "verdict": f"Xref Anomalies: {xref_anomalies[0]}",
            "flag": "danger"
        })
    elif objects.get("encrypted", 0):
        results.append({
            "engine": "Structure Check",
            "verdict": "Encrypted objects detected",
            "flag": "warn"
        })
    elif objects.get("total", 0) > 100:
        results.append({
            "engine": "Structure Check",
            "verdict": f"High object count: {objects['total']}",
            "flag": "warn"
        })
    else:
        results.append({
            "engine": "Structure Check",
            "verdict": "Normal PDF structure",
            "flag": "good"
        })

    # 8. Entropy Analyzer Engine
    if entropy_findings:
        results.append({
            "engine": "Entropy Analyzer",
            "verdict": f"High-entropy streams: {len(entropy_findings)} stream(s) > 7.0",
            "flag": "danger"
        })
    else:
        results.append({
            "engine": "Entropy Analyzer",
            "verdict": "All stream entropy levels are normal",
            "flag": "good"
        })

    # 9. Heuristic Engine
    danger_score = sum([
        3 if exploits else 0,
        2 if obfuscation else 0,
        2 if dangerous_kws else 0,
        1 if danger_urls else 0,
        1 if ips else 0,
        2 if entropy_findings else 0,
        2 if xref_anomalies else 0
    ])
    if danger_score >= 5:
        results.append({
            "engine": "Heuristic Engine",
            "verdict": "High-confidence malicious indicator cluster",
            "flag": "danger"
        })
    elif danger_score >= 2:
        results.append({
            "engine": "Heuristic Engine",
            "verdict": "Moderate threat indicators present",
            "flag": "warn"
        })
    else:
        results.append({
            "engine": "Heuristic Engine",
            "verdict": "No significant threat patterns",
            "flag": "good"
        })

    return results

def calculate_risk(
    keywords: List[str],
    js_blocks: List[str],
    urls: List[Dict],
    ips: List[str],
    exploits: List[Dict],
    obfuscation: List[str],
    objects: Dict,
    entropy_findings: Optional[List[Dict]] = None
) -> Tuple[int, str, List[Dict]]:
    """
    Computes a risk score (0-100), severity class, and a list of risk factors.
    """
    score = 0
    factors = []

    # 1. Keywords
    dangerous_kws = [k for k in keywords if k in DANGEROUS_KEYWORDS]
    if dangerous_kws:
        pts = min(len(dangerous_kws) * 8, 32)
        score += pts
        factors.append({"name": f"Dangerous keywords (\u00d7{len(dangerous_kws)})", "points": pts, "level": "high"})

    # 2. JS Blocks
    if js_blocks:
        pts = min(len(js_blocks) * 12, 24)
        score += pts
        factors.append({"name": f"JavaScript blocks (\u00d7{len(js_blocks)})", "points": pts, "level": "high"})

    # 3. Exploit Signatures
    if exploits:
        pts = min(len(exploits) * 20, 40)
        score += pts
        factors.append({"name": f"Exploit signatures (\u00d7{len(exploits)})", "points": pts, "level": "high"})

    # 4. Obfuscation
    if obfuscation:
        pts = min(len(obfuscation) * 5, 15)
        score += pts
        factors.append({"name": "Code obfuscation detected", "points": pts, "level": "high"})

    # 5. URLs
    danger_urls = [u for u in urls if u["risk"] == "danger"]
    if danger_urls:
        pts = min(len(danger_urls) * 8, 16)
        score += pts
        factors.append({"name": f"Suspicious URLs (\u00d7{len(danger_urls)})", "points": pts, "level": "high"})
    elif urls:
        score += 5
        factors.append({"name": f"External URLs (\u00d7{len(urls)})", "points": 5, "level": "med"})

    # 6. IPs
    if ips:
        pts = min(len(ips) * 5, 10)
        score += pts
        factors.append({"name": f"IP addresses (\u00d7{len(ips)})", "points": pts, "level": "med"})

    # 7. Embedded File objects
    if objects.get("embedded", 0):
        score += 8
        factors.append({"name": "Embedded file objects", "points": 8, "level": "med"})

    # 8. Encrypted objects
    if objects.get("encrypted", 0):
        score += 5
        factors.append({"name": "Encrypted objects", "points": 5, "level": "med"})

    # 9. Entropy findings (New Requirement)
    if entropy_findings:
        score += 10
        factors.append({"name": "High-entropy stream (possible packed payload)", "points": 10, "level": "high"})

    # Cap score at 100
    score = min(score, 100)

    # Establish severity
    if score >= 75:
        severity = "MALICIOUS"
    elif score >= 35:
        severity = "SUSPICIOUS"
    else:
        severity = "CLEAN"

    return score, severity, factors

def build_mitigation(
    severity: str,
    keywords: List[str],
    js_blocks: List[str],
    urls: List[Dict],
    ips: List[str],
    exploits: List[Dict],
    entropy_findings: Optional[List[Dict]] = None,
    xref_anomalies: Optional[List[str]] = None
) -> List[str]:
    """
    Builds mitigation steps depending on risk factors and severity.
    """
    steps = []
    
    if severity == "MALICIOUS":
        steps.append("Immediately quarantine the file \u2014 do NOT open on production systems")
    if exploits:
        steps.append(f"Patch Adobe Reader/Acrobat immediately ({exploits[0]['cve']} detected)")
    if js_blocks:
        steps.append("Disable JavaScript execution in all PDF readers enterprise-wide")
        
    danger_urls = [u["url"] for u in urls if u["risk"] == "danger"]
    if danger_urls:
        steps.append(f"Block malicious domains/URLs at firewall: {danger_urls[0][:60]}")
    if ips:
        steps.append(f"Block suspicious IPs at perimeter: {', '.join(ips[:3])}")
    if "/EmbeddedFile" in keywords:
        steps.append("Scan for embedded executables using antivirus tools")
    if "/OpenAction" in keywords or "/Launch" in keywords:
        steps.append("Disable auto-open actions in PDF reader security settings")
        
    # Custom anomalies mitigations
    if entropy_findings:
        steps.append("Extract high-entropy streams manually for payload decryption analysis")
    if xref_anomalies:
        steps.append("Deconstruct PDF structure to inspect for malicious incremental updates")
        
    if severity != "CLEAN":
        steps.append("Submit file hash to VirusTotal or threat intelligence platform")
        steps.append("Alert SOC team and document this incident")
    else:
        steps.append("No immediate action required \u2014 file appears benign")
        steps.append("Continue regular security awareness training")
        steps.append("Keep PDF reader software updated as standard practice")
        
    return steps
