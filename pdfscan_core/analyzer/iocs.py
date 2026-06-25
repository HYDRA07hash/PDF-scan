import re

# Non-backtracking URL regex pattern: uses a simple negated character class 
# to capture URLs in linear time without exponential backtracking risk.
URL_PATTERN = re.compile(
    r"https?://[^\s<>\"\x00-\x1f\x7f-\xff]+", re.IGNORECASE
)

# Standard IP and Email patterns without nested repeating structures
IP_PATTERN = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
)
EMAIL_PATTERN = re.compile(
    r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b"
)

def extract_iocs(raw: bytes, streams: list[bytes]) -> tuple[list[dict], list[str], list[str]]:
    """
    Scans the raw PDF data and decompressed stream content for Indicators of Compromise (IOCs):
      - URLs (classified into info, warn, or danger depending on SSL and keywords)
      - IP Addresses (filtering out localhost/loopback for risk scoring, preserving for display)
      - Email Addresses
      
    Args:
        raw: Raw bytes of the PDF file.
        streams: List of decompressed/decoded stream payloads.
        
    Returns:
        A tuple of (classified_urls, suspicious_ips, emails).
    """
    # Decode and combine all text data safely using latin-1 (which preserves bytes 1-to-1)
    all_text = raw.decode("latin-1", errors="replace")
    for stream in streams:
        all_text += stream.decode("latin-1", errors="replace")

    # Find unique instances
    urls = list(set(URL_PATTERN.findall(all_text)))
    ips = list(set(IP_PATTERN.findall(all_text)))
    emails = list(set(EMAIL_PATTERN.findall(all_text)))

    # Filter out local loopback (127.x.x.x) and unrouteable IPs (0.x.x.x)
    suspicious_ips = [
        ip for ip in ips
        if not ip.startswith("127.") and not ip.startswith("0.")
    ]

    # Classify URL risk
    classified_urls = []
    suspicious_keywords = [
        "malware", "payload", "shell", "drop", "exploit", "hack",
        "phish", "c2", "cmd", "bot", "rat", "trojan"
    ]
    
    # Cap at 20 URLs to avoid flooding the response
    for url in urls[:20]:
        risk = "info"
        low_url = url.lower()
        if any(kw in low_url for kw in suspicious_keywords):
            risk = "danger"
        elif not url.startswith("https"):
            risk = "warn"
            
        classified_urls.append({"url": url, "risk": risk})

    return classified_urls, suspicious_ips, emails
