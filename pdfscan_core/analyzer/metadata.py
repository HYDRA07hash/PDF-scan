import re
import logging

logger = logging.getLogger(__name__)

def extract_metadata(raw: bytes) -> dict:
    """
    Parses metadata fields out of the raw PDF content:
      - Author, Creator, Producer, Title, Subject, Keywords, CreationDate, ModDate
      - PDF Version (e.g. %PDF-1.4)
      - Page count: Counts /Type /Page objects exactly, ignoring /Pages.
      - Linearized: Detects if the PDF contains a /Linearized dictionary in the first 1KB.
      
    Args:
        raw: Raw bytes of the PDF file.
        
    Returns:
        A dictionary containing the parsed metadata fields.
    """
    meta = {}
    
    # Standard metadata field patterns
    patterns = {
        "Author": rb"/Author\s*\(([^)]*)\)",
        "Creator": rb"/Creator\s*\(([^)]*)\)",
        "Producer": rb"/Producer\s*\(([^)]*)\)",
        "Title": rb"/Title\s*\(([^)]*)\)",
        "Subject": rb"/Subject\s*\(([^)]*)\)",
        "Keywords": rb"/Keywords\s*\(([^)]*)\)",
        "CreationDate": rb"/CreationDate\s*\(([^)]*)\)",
        "ModDate": rb"/ModDate\s*\(([^)]*)\)",
    }

    for key, pat in patterns.items():
        m = re.search(pat, raw)
        if m:
            try:
                # Decoded via latin-1 as per PDF specs
                val = m.group(1).decode("latin-1", errors="replace").strip()
                meta[key] = val
            except Exception as e:
                logger.warning("Error parsing metadata field %s: %s", key, e)
                meta[key] = ""
        else:
            meta[key] = ""

    # PDF Version check
    ver = re.search(rb"%PDF-(\d+\.\d+)", raw)
    meta["PDFVersion"] = ver.group(1).decode("ascii", errors="ignore") if ver else "Unknown"

    # Page count check (using \b boundary to avoid matching /Pages)
    pages = re.findall(rb"/Type\s*/Page\b", raw)
    meta["Pages"] = len(pages) if pages else "Unknown"

    # Linearized (Fast Web View) check in the first 1024 bytes
    head = raw[:1024]
    meta["Linearized"] = b"/Linearized" in head

    return meta
