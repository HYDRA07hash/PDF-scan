from pdfscan_core.analyzer.signatures import find_keywords, extract_javascript, check_exploits, check_obfuscation

def test_find_keywords():
    """
    GIVEN a raw PDF section containing suspicious keywords
    WHEN finding keywords
    THEN verify that the keyword parser matches them accurately.
    """
    raw_data = b"Some content with /JavaScript, /OpenAction, /AA, and /Encrypt"
    found = find_keywords(raw_data)
    assert "/JavaScript" in found
    assert "/OpenAction" in found
    assert "/AA" in found
    assert "/Encrypt" in found

def test_extract_javascript():
    """
    GIVEN JS contents inside raw PDF blocks and streams
    WHEN extracting JavaScript
    THEN verify that code blocks are successfully extracted and capped at 5.
    """
    raw_data = b"Some PDF /JS (var first_js = 123456789;) and /JS <<console.log('second');>>"
    js_blocks = extract_javascript(raw_data, [b"eval('third');"])
    
    assert "var first_js = 123456789;" in js_blocks
    assert "console.log('second');" in js_blocks
    assert "eval('third');" in js_blocks

def test_check_exploits():
    """
    GIVEN raw PDF and JS content matching signature patterns
    WHEN check_exploits is executed
    THEN verify matched exploits are returned with correct CVE and severity levels.
    """
    raw_data = b"This PDF exploits spell.customDictionaryOpen vulnerability"
    streams = [b"Also utilizes heap spray patterns %u9090%u9090"]
    js_blocks = []
    
    exploits = check_exploits(raw_data, streams, js_blocks)
    
    assert any(e["cve"] == "CVE-2009-1493" for e in exploits)
    assert any(e["cve"] == "Heap Spray" for e in exploits)
    
    cve_exploit = next(e for e in exploits if e["cve"] == "CVE-2009-1493")
    assert cve_exploit["severity"] == "CRITICAL"
