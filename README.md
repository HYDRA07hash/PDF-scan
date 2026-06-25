# PDFScan — PDF Malware Analysis Toolkit

A full-stack web application for static analysis of PDF files, built for SOC analysts, incident responders, and cybersecurity students. Inspired by VirusTotal's UI/UX design.

---

## Features

- **Real static analysis** — no sandbox execution needed
- **Shannon Entropy Analysis** [NEW] — calculates Shannon entropy on PDF streams to detect encrypted or packed payloads.
- **Hex Stream Decoding** [NEW] — decodes `/ASCIIHexDecode` (or `/AHx`) stream filters to inspect hidden scripts/content.
- **Xref Anomaly Detection** [NEW] — parses PDF cross-reference tables to flag multiple xref sections (indicates incremental update injections) and out-of-bounds object offsets.
- **PDF Linearization Check** [NEW] — scans the first 1KB of the file for the `/Linearized` fast web view marker.
- **Zip-Bomb Protection** [NEW] — enforces a 5MB decompression limit on all stream extraction tasks using `zlib.decompressobj()`.
- **Pre-disk Magic Byte Verification** [NEW] — rejects files that do not start with `b'%PDF-'` before saving to disk.
- **Path Traversal Protection** [NEW] — sanitizes `/api/report/<filename>` arguments, rejecting `..`, `/`, `\` and non-JSON targets.
- **Rate Limiting** [NEW] — caps analyze uploads to 10 per minute per IP address.
- **Metadata extraction** — author, creator, dates, PDF version, page count (fixed to prevent counting `/Pages` catalog node elements)
- **Object enumeration** — counts all PDF objects, streams, embedded files, JavaScript blocks, and image XObjects
- **Keyword detection** — scans for 30+ suspicious PDF keywords (`/JavaScript`, `/OpenAction`, `/EmbeddedFile`, etc.)
- **JavaScript extraction** — extracts and displays JS code from PDF streams
- **Obfuscation detection** — detects `eval()`, `unescape()`, `atob()`, hex encoding, heap spray patterns
- **IOC extraction** — ReDoS-safe regex extraction of URLs, IP addresses, email addresses
- **Exploit signatures** — checks against CVE-2008-2992, CVE-2009-1492, CVE-2009-4324, CVE-2010-0188, heap spray patterns
- **9 detection engines** — PDFID, pdf-parser, obfuscation scan, exploit scanner, IOC scanner, metadata check, structure check, entropy analyzer [NEW], heuristic engine
- **Risk scoring** — 0–100 score with factor breakdown (CLEAN / SUSPICIOUS / MALICIOUS)
- **Report listing history** [NEW] — paginated report history sorting saved JSON reports
- **Uptime & Uploader Health** [NEW] — reports server uptime and free space remaining on both reports and uploads directories
- **Report generation** — export `.txt` or `.json` reports
- **Hash computation** — MD5, SHA-1, SHA-256

---

## Project Structure

```
pdfscan/
├── app.py                      # Standalone entry point (imports from pdfscan_core)
├── requirements.txt            # Python dependencies with pinned versions
├── Procfile                    # For Heroku/Render deployment
├── Dockerfile                  # For Docker deployment
├── docker-compose.yml          # For local Docker development
├── .env                        # Local environment file (loaded on startup)
├── .env.example                # Example environment template
├── CHANGELOG.md                # Detailed list of improvements
├── templates/
│   └── index.html              # Full frontend UI
├── pdfscan_core/               # Modular application core package
│   ├── __init__.py             # Flask App Factory (create_app())
│   ├── config.py               # Env configuration loader
│   ├── logging_config.py       # Rotating logging setup
│   ├── utils.py                # File validation/hashes helpers
│   ├── routes.py               # Flask routes blueprint
│   ├── cleanup.py              # Startup uploads cleanup task
│   └── analyzer/               # PDF static analysis pipeline
│       ├── __init__.py         # run_full_analysis() pipeline entrypoint
│       ├── entropy.py          # Shannon entropy calculations
│       ├── metadata.py         # Metadata, page counts, linearization
│       ├── objects.py          # Object count, hex decoding, zip-bomb cap
│       ├── xref.py             # Xref table anomalies
│       ├── iocs.py             # IOC regex extractors
│       ├── signatures.py       # Keywords, CVEs, obfuscation JS checks
│       └── scoring.py          # Risk scoring, mitigations, engines verdicts
└── tests/                      # Pytest unit and integration tests
```

---

## Local Setup (Python)

### Prerequisites
- Python 3.11 or higher
- pip

### Steps

```bash
# 1. CD to the project folder
cd pdfscan

# 2. Create virtual environment
python -m venv venv

# Activate on Windows:
venv\Scripts\activate

# Activate on Mac/Linux:
source venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Copy environmental template
copy .env.example .env

# 5. Run the app
python app.py

# 6. Open in browser
# http://localhost:5000
```

---

## Running Tests

Verify application security controls and parsing pipelines using `pytest`:

```bash
# Run all tests
pytest

# Run tests with verbose output
pytest -v
```

---

## Local Setup (Docker)

```bash
# Build and run with Docker Compose
docker-compose up --build

# Or with plain Docker:
docker build -t pdfscan .
docker run -p 5000:5000 pdfscan

# Open http://localhost:5000
```

---

## API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET`  | `/` | Main web UI |
| `POST` | `/api/analyze` | Upload and analyze a PDF |
| `GET`  | `/api/reports` | Get a paginated list of saved JSON reports |
| `GET`  | `/api/report/<filename>` | Serves a specific JSON report |
| `GET`  | `/api/health` | Health check (uptime, disk usage details) |

### POST /api/analyze

**Request:** `multipart/form-data` with field `file` containing the PDF.

**Response (JSON):**
```json
{
  "filename": "sample.pdf",
  "filesize": 284672,
  "md5": "a3f8c9b2...",
  "sha1": "...",
  "sha256": "...",
  "analyzed_at": "2026-06-22T10:15:00",
  "metadata": { 
     "Author": "...", 
     "Creator": "...", 
     "Pages": 3, 
     "PDFVersion": "1.4",
     "Linearized": false 
  },
  "objects": { "total": 47, "js": 3, "streams": 12, "images": 2, ... },
  "keywords": ["/JavaScript", "/OpenAction"],
  "javascript": ["eval(...)"],
  "urls": [{ "url": "http://...", "risk": "danger" }],
  "ips": ["185.220.101.47"],
  "emails": [],
  "exploits": [{ "cve": "CVE-2010-0188", "desc": "...", "cvss": "9.3", "severity": "CRITICAL" }],
  "obfuscation": ["eval()", "unescape()"],
  "detections": [{ "engine": "PDFID", "verdict": "...", "flag": "danger" }],
  "risk_score": 87,
  "severity": "MALICIOUS",
  "risk_factors": [{ "name": "JavaScript blocks", "points": 24, "level": "high" }],
  "mitigation": ["Quarantine the file immediately", "..."],
  "entropy_findings": [{"stream_index": 0, "entropy": 7.85}],
  "xref_anomalies": ["Multiple xref sections detected (possible incremental update injection)"]
}
```

---

## Disclaimer

This tool performs **static analysis only** — uploaded files are never executed. It is intended for educational and defensive security purposes. Always analyze suspicious files in isolated, controlled environments.
