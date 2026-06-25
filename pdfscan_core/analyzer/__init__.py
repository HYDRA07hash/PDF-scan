import os
import datetime
from pdfscan_core.utils import compute_hashes
from pdfscan_core.analyzer.metadata import extract_metadata
from pdfscan_core.analyzer.objects import count_objects, extract_streams
from pdfscan_core.analyzer.entropy import calculate_stream_entropy
from pdfscan_core.analyzer.xref import check_xref_anomalies
from pdfscan_core.analyzer.iocs import extract_iocs
from pdfscan_core.analyzer.signatures import find_keywords, extract_javascript, check_exploits, check_obfuscation
from pdfscan_core.analyzer.scoring import run_engines, calculate_risk, build_mitigation

def run_full_analysis(filepath: str, original_filename: str) -> dict:
    """
    Executes the full static malware analysis pipeline on a PDF file:
      - Computes file hashes (MD5, SHA1, SHA256)
      - Extracts file metadata and counts page numbers
      - Identifies linearization status
      - Evaluates the total object counts and checks for image XObject elements
      - Extracts and decompresses PDF stream objects up to a 5MB limit
      - Decodes ASCIIHex stream filters
      - Analyzes stream Shannon entropy, flagging entropy > 7.0
      - Parses the xref tables to find structures anomalies
      - Scans for suspicious and dangerous PDF keywords
      - Extracts potential JavaScript blocks
      - Extracts and classifies URLs, IPs, and Email addresses
      - Matches exploit signatures (known CVEs, heap spray patterns)
      - Detects JS obfuscation markers
      - Simulates multi-engine scanning and calculates final threat level & score
      - Builds mitigation recommendations
      
    Args:
        filepath: Full path to the PDF document to scan.
        original_filename: The human-readable name of the file.
        
    Returns:
        A dictionary containing the full analysis report.
    """
    file_size = os.path.getsize(filepath)
    md5_val, sha1_val, sha256_val = compute_hashes(filepath)

    with open(filepath, "rb") as f:
        raw = f.read()

    # Module pipeline execution
    metadata = extract_metadata(raw)
    objects = count_objects(raw)
    streams = extract_streams(raw)
    xref_anomalies = check_xref_anomalies(raw)
    keywords = find_keywords(raw)
    js_blocks = extract_javascript(raw, streams)
    urls, ips, emails = extract_iocs(raw, streams)
    exploits = check_exploits(raw, streams, js_blocks)
    obfuscation = check_obfuscation(js_blocks, streams)

    # Shannon Entropy analysis of all streams
    entropy_findings = []
    for idx, stream in enumerate(streams):
        entropy_val = calculate_stream_entropy(stream)
        if entropy_val > 7.0:
            entropy_findings.append({
                "stream_index": idx,
                "entropy": round(entropy_val, 4)
            })

    # Run engines verdict simulation
    detections = run_engines(
        keywords=keywords,
        js_blocks=js_blocks,
        urls=urls,
        ips=ips,
        exploits=exploits,
        obfuscation=obfuscation,
        objects=objects,
        metadata=metadata,
        entropy_findings=entropy_findings,
        xref_anomalies=xref_anomalies
    )

    # Calculate overall risk score
    risk_score, severity, risk_factors = calculate_risk(
        keywords=keywords,
        js_blocks=js_blocks,
        urls=urls,
        ips=ips,
        exploits=exploits,
        obfuscation=obfuscation,
        objects=objects,
        entropy_findings=entropy_findings
    )

    # Build actionable mitigation guidelines
    mitigation = build_mitigation(
        severity=severity,
        keywords=keywords,
        js_blocks=js_blocks,
        urls=urls,
        ips=ips,
        exploits=exploits,
        entropy_findings=entropy_findings,
        xref_anomalies=xref_anomalies
    )

    # Summary counts
    det_count = len([d for d in detections if d["flag"] != "good"])
    clean_count = len([d for d in detections if d["flag"] == "good"])

    # Package findings into standard schema
    result = {
        "filename": original_filename,
        "filesize": file_size,
        "md5": md5_val,
        "sha1": sha1_val,
        "sha256": sha256_val,
        "analyzed_at": datetime.datetime.now().isoformat(),
        "metadata": metadata,
        "objects": objects,
        "keywords": keywords,
        "javascript": js_blocks,
        "urls": urls,
        "ips": ips,
        "emails": emails,
        "exploits": exploits,
        "obfuscation": obfuscation,
        "detections": detections,
        "detection_count": det_count,
        "clean_count": clean_count,
        "engine_count": len(detections),
        "risk_score": risk_score,
        "severity": severity,
        "risk_factors": risk_factors,
        "mitigation": mitigation,
        "entropy_findings": entropy_findings,
        "xref_anomalies": xref_anomalies
    }

    return result
