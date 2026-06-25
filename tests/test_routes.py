import io
import json

def test_analyze_valid_pdf(client, minimal_pdf):
    """
    GIVEN a valid minimal PDF
    WHEN calling POST /api/analyze
    THEN verify it returns HTTP 200 with correct schema structure.
    """
    data = {
        "file": (io.BytesIO(minimal_pdf), "sample.pdf")
    }
    response = client.post("/api/analyze", data=data, content_type="multipart/form-data")
    assert response.status_code == 200
    
    body = json.loads(response.data)
    assert body["filename"] == "sample.pdf"
    assert "risk_score" in body
    assert "severity" in body
    assert "metadata" in body
    assert "entropy_findings" in body
    assert "xref_anomalies" in body

def test_analyze_invalid_extension(client):
    """
    GIVEN a file with an invalid extension
    WHEN calling POST /api/analyze
    THEN verify it returns HTTP 400.
    """
    data = {
        "file": (io.BytesIO(b"%PDF-1.4\n"), "sample.txt")
    }
    response = client.post("/api/analyze", data=data, content_type="multipart/form-data")
    assert response.status_code == 400
    
    body = json.loads(response.data)
    assert "error" in body
    assert "Only PDF files are allowed" in body["error"]

def test_analyze_magic_byte_failure(client):
    """
    GIVEN a file with a PDF extension but invalid magic byte header
    WHEN calling POST /api/analyze
    THEN verify it returns HTTP 400.
    """
    # Allowed extension, but fails magic bytes check
    data = {
        "file": (io.BytesIO(b"NOTAPDFCONTENT\n"), "fake.pdf")
    }
    response = client.post("/api/analyze", data=data, content_type="multipart/form-data")
    assert response.status_code == 400
    
    body = json.loads(response.data)
    assert "error" in body
    assert "Invalid file format: Not a valid PDF document." in body["error"]

def test_health_endpoint(client):
    """
    GIVEN the application health check endpoint
    WHEN calling GET /api/health
    THEN verify it returns uptime, version, and disk status.
    """
    response = client.get("/api/health")
    assert response.status_code == 200
    
    body = json.loads(response.data)
    assert body["status"] == "ok"
    assert "uptime_seconds" in body
    assert "disk" in body
    assert "uploads_free_mb" in body["disk"]
    assert "reports_free_mb" in body["disk"]

def test_reports_pagination_shape(client):
    """
    GIVEN the saved reports endpoint
    WHEN calling GET /api/reports
    THEN verify the return JSON structure conforms to pagination standards.
    """
    response = client.get("/api/reports?page=1&per_page=5")
    assert response.status_code == 200
    
    body = json.loads(response.data)
    assert "reports" in body
    assert "total" in body
    assert body["page"] == 1
    assert body["per_page"] == 5
    assert "pages" in body

def test_report_path_traversal_rejection(client):
    """
    GIVEN various path traversal payloads in filename parameters
    WHEN calling GET /api/report/<filename>
    THEN verify the requests are rejected with HTTP 400.
    """
    # 1. Backtracking traversal attempt
    response1 = client.get("/api/report/..%2F..%2Fetc%2Fpasswd")
    assert response1.status_code == 400
    
    # 2. Windows separators
    response2 = client.get("/api/report/reports\\secrets.json")
    assert response2.status_code == 400
    
    # 3. Non-json type extension check
    response3 = client.get("/api/report/report.txt")
    assert response3.status_code == 400
