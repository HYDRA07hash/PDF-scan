from pdfscan_core.analyzer.metadata import extract_metadata

def test_extract_metadata_minimal_pdf(minimal_pdf: bytes):
    """
    GIVEN a syntactically valid minimal PDF
    WHEN metadata extraction is executed
    THEN verify standard keys are present, version is parsed, and page count is 1.
    """
    meta = extract_metadata(minimal_pdf)
    assert meta["PDFVersion"] == "1.4"
    assert meta["Pages"] == 1
    assert meta["Linearized"] is False
    assert "Author" in meta
    assert "Title" in meta

def test_extract_metadata_linearized():
    """
    GIVEN a PDF content containing a /Linearized tag in the header
    WHEN metadata extraction is executed
    THEN verify the Linearized field evaluates to True.
    """
    linear_pdf = b"%PDF-1.4\n1 0 obj\n<< /Linearized 1 /Type /Catalog /Pages 2 0 R >>\nendobj\n"
    meta = extract_metadata(linear_pdf)
    assert meta["Linearized"] is True

def test_page_count_accuracy():
    """
    GIVEN a raw PDF payload containing both /Type /Page and /Type /Pages
    WHEN page count parser runs
    THEN verify only the /Type /Page objects are counted (distinct from /Pages).
    """
    # Contains three /Type /Page nodes, and one /Type /Pages node. Total pages should be 3.
    mixed_content = (
        b"<< /Type /Pages /Count 3 >>\n"
        b"<< /Type /Page /Parent 2 0 R >>\n"
        b"<< /Type/Page/Parent 2 0 R >>\n"
        b"<< /Type  /Page  /Parent 2 0 R >>\n"
    )
    meta = extract_metadata(mixed_content)
    assert meta["Pages"] == 3
