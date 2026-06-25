import re

SUSPICIOUS_KEYWORDS = [
    "/JavaScript", "/JS", "/OpenAction", "/AA", "/EmbeddedFile",
    "/Launch", "/URI", "/SubmitForm", "/ImportData", "/RichMedia",
    "/XFA", "/AcroForm", "/Encrypt", "/ObjStm", "/XObject",
    "/Colors", "/JBIG2Decode", "/ASCIIHexDecode", "/ASCII85Decode",
    "/LZWDecode", "/FlateDecode", "/RunLengthDecode", "/CCITTFaxDecode",
    "/DCTDecode", "/JPXDecode", "/Crypt", "/Filter"
]

DANGEROUS_KEYWORDS = [
    "/JavaScript", "/JS", "/OpenAction", "/AA", "/EmbeddedFile",
    "/Launch", "/XFA", "/JBIG2Decode", "/Encrypt", "/ObjStm"
]

OBFUSCATION_PATTERNS = [
    r"eval\s*\(",
    r"unescape\s*\(",
    r"String\.fromCharCode",
    r"\\u[0-9a-fA-F]{4}",
    r"base64",
    r"atob\s*\(",
    r"0x[0-9a-fA-F]{4,}",
    r"%u[0-9a-fA-F]{4}",
    r"charCodeAt",
    r"fromCharCode",
]

EXPLOIT_SIGNATURES = [
    {"pattern": r"util\.printf\s*\(", "cve": "CVE-2008-2992", "desc": "Adobe Reader util.printf() buffer overflow", "cvss": "9.3"},
    {"pattern": r"getAnnots\s*\(", "cve": "CVE-2009-1492", "desc": "Adobe Reader getAnnots() arbitrary code execution", "cvss": "9.3"},
    {"pattern": r"spell\.customDictionaryOpen", "cve": "CVE-2009-1493", "desc": "Adobe Reader customDictionaryOpen exploit", "cvss": "9.3"},
    {"pattern": r"media\.newPlayer", "cve": "CVE-2009-4324", "desc": "Adobe Reader newPlayer() use-after-free", "cvss": "9.3"},
    {"pattern": r"%u9090|\\u9090|\x90{10,}", "cve": "Heap Spray", "desc": "NOP sled / heap spray shellcode pattern", "cvss": "N/A"},
    {"pattern": r"this\.colSpan\s*=", "cve": "CVE-2010-0188", "desc": "LibTIFF integer overflow in Adobe Reader \u22649.3", "cvss": "9.3"},
    {"pattern": r"app\.setInterval\s*\(", "cve": "CVE-2010-0188", "desc": "Suspicious setInterval abuse pattern", "cvss": "N/A"},
    {"pattern": r"new\s+Array\s*\(\s*[0-9]{3,}", "cve": "Heap Spray", "desc": "Large array allocation - possible heap spray", "cvss": "N/A"},
]

def find_keywords(raw: bytes) -> list[str]:
    """
    Search raw bytes of a PDF for suspicious keywords.
    
    Args:
        raw: Raw bytes of the PDF.
        
    Returns:
        List of found keywords.
    """
    found = []
    for kw in SUSPICIOUS_KEYWORDS:
        if kw.encode("ascii", errors="ignore") in raw:
            found.append(kw)
    return found

def extract_javascript(raw: bytes, streams: list[bytes]) -> list[str]:
    """
    Extract JavaScript blocks from direct PDF content or decompressed streams.
    
    Args:
        raw: Raw bytes of the PDF.
        streams: Decompressed streams.
        
    Returns:
        A list of up to 5 JavaScript snippets found in the PDF.
    """
    js_blocks = []
    
    # 1. Direct JS patterns in raw data
    js_patterns = [
        re.compile(rb"/JS\s*\(([^)]{10,})\)", re.DOTALL),
        re.compile(rb"/JS\s*<<([^>]{10,})>>", re.DOTALL),
    ]
    for pat in js_patterns:
        for m in pat.finditer(raw):
            snippet = m.group(1).decode("latin-1", errors="replace").strip()
            if snippet and snippet not in js_blocks:
                js_blocks.append(snippet[:2000])

    # 2. Obfuscated or JS-like snippets inside decompressed streams
    for stream in streams:
        text = stream.decode("latin-1", errors="replace")
        for pat in OBFUSCATION_PATTERNS:
            if re.search(pat, text, re.IGNORECASE):
                snippet = text[:1500].strip()
                if snippet and snippet not in js_blocks:
                    js_blocks.append(snippet)
                break

    return js_blocks[:5]  # Cap at 5 snippets max

def check_exploits(raw: bytes, streams: list[bytes], js_blocks: list[str]) -> list[dict]:
    """
    Compares PDF strings and extracted JS code against exploit patterns.
    
    Args:
        raw: Raw bytes of the PDF.
        streams: List of decompressed streams.
        js_blocks: Extracted JavaScript blocks.
        
    Returns:
        A list of exploit dictionaries matched.
    """
    found = []
    all_text = raw.decode("latin-1", errors="replace")
    for s in streams:
        all_text += s.decode("latin-1", errors="replace")
    for js in js_blocks:
        all_text += js

    for sig in EXPLOIT_SIGNATURES:
        if re.search(sig["pattern"], all_text, re.IGNORECASE | re.DOTALL):
            if not any(e["cve"] == sig["cve"] for e in found):
                # Calculate severity dynamically
                cvss_str = sig["cvss"].replace("N/A", "0")
                try:
                    cvss_val = float(cvss_str)
                except ValueError:
                    cvss_val = 0.0
                    
                if cvss_val >= 9.0:
                    severity = "CRITICAL"
                elif cvss_val >= 7.0:
                    severity = "HIGH"
                else:
                    severity = "MEDIUM"
                    
                found.append({
                    "cve": sig["cve"],
                    "desc": sig["desc"],
                    "cvss": sig["cvss"],
                    "severity": severity
                })
    return found

def check_obfuscation(js_blocks: list[str], streams: list[bytes]) -> list[str]:
    """
    Scans JS blocks and decompressed streams for patterns indicating code obfuscation.
    
    Args:
        js_blocks: Extracted JS snippets.
        streams: Decompressed streams.
        
    Returns:
        List of matched obfuscation keywords (up to 8).
    """
    findings = []
    all_text = " ".join(js_blocks)
    for s in streams:
        all_text += s.decode("latin-1", errors="replace")

    for pat in OBFUSCATION_PATTERNS:
        if re.search(pat, all_text, re.IGNORECASE):
            # Format pattern for readability in reports
            clean_name = pat.replace(r"\s*\(", "()").replace(r"\.", ".").replace(r"\b", "")
            findings.append(clean_name)
            
    return list(set(findings))[:8]
