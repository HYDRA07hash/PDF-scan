from pdfscan_core.analyzer.iocs import extract_iocs

def test_extract_iocs_no_matches():
    """
    GIVEN benign content without URLs, IPs, or email patterns
    WHEN extract_iocs is executed
    THEN verify that the returned containers are completely empty.
    """
    raw_data = b"Hello from benign PDF document container"
    urls, ips, emails = extract_iocs(raw_data, [])
    assert len(urls) == 0
    assert len(ips) == 0
    assert len(emails) == 0

def test_extract_iocs_basic():
    """
    GIVEN a PDF payload containing a URL, IP, and Email
    WHEN extract_iocs runs
    THEN verify all elements are extracted correctly.
    """
    raw_data = b"Please contact support@pdfscan.local. Visit http://192.168.1.1 or https://trusted-endpoint.com/api"
    urls, ips, emails = extract_iocs(raw_data, [])
    
    assert any(u["url"] == "https://trusted-endpoint.com/api" for u in urls)
    assert "192.168.1.1" in ips
    assert "support@pdfscan.local" in emails

def test_extract_iocs_classification():
    """
    GIVEN various URLs of different types (http, secure https, malicious-keywords)
    WHEN extract_iocs runs
    THEN verify each URL is correctly classified into danger, warn, or info levels.
    """
    raw_data = (
        b"Visit http://unsafe-http.org for warn.\n"
        b"Visit https://secure-endpoint.com for info.\n"
        b"Visit https://evil-c2-malware-server.com for danger.\n"
    )
    urls, _, _ = extract_iocs(raw_data, [])
    
    warn_url = next(u for u in urls if u["url"] == "http://unsafe-http.org")
    info_url = next(u for u in urls if u["url"] == "https://secure-endpoint.com")
    danger_url = next(u for u in urls if u["url"] == "https://evil-c2-malware-server.com")
    
    assert warn_url["risk"] == "warn"
    assert info_url["risk"] == "info"
    assert danger_url["risk"] == "danger"
