import re

def check_xref_anomalies(raw: bytes) -> list[str]:
    """
    Inspects the cross-reference (xref) table structure of a PDF to detect:
      - Multiple xref sections (suggesting incremental update injection or exploits).
      - Offsets in xref entries pointing beyond the actual size of the PDF file.
      
    Args:
        raw: Raw bytes of the PDF.
        
    Returns:
        A list of strings describing any detected anomalies.
    """
    findings = []
    
    # Count occurrences of standard xref keyword (with word boundaries)
    xref_count = len(re.findall(rb"\bxref\b", raw))
    if xref_count > 1:
        findings.append("Multiple xref sections detected (possible incremental update injection)")

    # Scan for xref table entry patterns: 10 digits, space, 5 digits, space, 'n' (in-use object)
    # Example: 0000000017 00000 n
    file_size = len(raw)
    offset_pattern = re.compile(rb"\b(\d{10})\s+(\d{5})\s+n\b")
    
    for m in offset_pattern.finditer(raw):
        offset = int(m.group(1))
        if offset >= file_size:
            findings.append("Out-of-bounds xref offset detected")
            break  # Limit to a single report of this type
            
    return findings
