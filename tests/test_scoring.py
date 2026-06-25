from pdfscan_core.analyzer.scoring import calculate_risk, run_engines, build_mitigation

def test_calculate_risk_clean():
    """
    GIVEN benign analysis results (no detections, no JS, no exploits)
    WHEN calculating final risk score
    THEN verify score is 0, severity is CLEAN, and factors is empty.
    """
    score, severity, factors = calculate_risk(
        keywords=[],
        js_blocks=[],
        urls=[],
        ips=[],
        exploits=[],
        obfuscation=[],
        objects={}
    )
    assert score == 0
    assert severity == "CLEAN"
    assert len(factors) == 0

def test_calculate_risk_malicious():
    """
    GIVEN highly suspicious indicators (exploits, JavaScript, obfuscation)
    WHEN calculating final risk score
    THEN verify score exceeds threshold and severity is MALICIOUS.
    """
    score, severity, factors = calculate_risk(
        keywords=["/JavaScript", "/JS", "/OpenAction"],
        js_blocks=["some javascript block code"],
        urls=[{"url": "http://evil.com", "risk": "danger"}],
        ips=["8.8.8.8"],
        exploits=[{"cve": "CVE-2010-0188", "cvss": "9.3", "severity": "CRITICAL"}],
        obfuscation=["eval()"],
        objects={"embedded": 1}
    )
    assert score >= 75
    assert severity == "MALICIOUS"
    assert any(f["name"] == "Code obfuscation detected" for f in factors)
    assert any("Exploit signatures" in f["name"] for f in factors)

def test_calculate_risk_entropy():
    """
    GIVEN a high entropy stream indicator
    WHEN calculating final risk score
    THEN verify that 10 risk points are added with the correct factor name.
    """
    entropy_findings = [{"stream_index": 0, "entropy": 7.8}]
    score, severity, factors = calculate_risk(
        keywords=[],
        js_blocks=[],
        urls=[],
        ips=[],
        exploits=[],
        obfuscation=[],
        objects={},
        entropy_findings=entropy_findings
    )
    assert score == 10
    assert any(f["name"] == "High-entropy stream (possible packed payload)" for f in factors)

def test_build_mitigation():
    """
    GIVEN malicious indicator triggers
    WHEN generating mitigation plan
    THEN verify the appropriate network and system defensive steps are recommended.
    """
    steps = build_mitigation(
        severity="MALICIOUS",
        keywords=["/JavaScript", "/EmbeddedFile"],
        js_blocks=["js"],
        urls=[{"url": "http://c2-malicious.org", "risk": "danger"}],
        ips=["192.168.1.1"],
        exploits=[{"cve": "CVE-2008-2992"}]
    )
    assert "Immediately quarantine the file" in steps[0]
    assert any("Block malicious domains/URLs" in s for s in steps)
    assert any("Disable JavaScript execution" in s for s in steps)
