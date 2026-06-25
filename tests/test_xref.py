from pdfscan_core.analyzer.xref import check_xref_anomalies

def test_check_xref_anomalies_clean():
    """
    GIVEN a PDF payload with a single standard cross-reference table and valid offsets
    WHEN check_xref_anomalies is executed
    THEN verify that no warnings or anomalies are reported.
    """
    raw_data = (
        b"%PDF-1.4\n"
        b"xref\n"
        b"0 1\n"
        b"0000000010 00000 n\n"
        b"trailer\n"
        b"<< /Size 1 >>\n"
    )
    anomalies = check_xref_anomalies(raw_data)
    assert len(anomalies) == 0

def test_check_xref_anomalies_multiple():
    """
    GIVEN a PDF payload containing multiple xref keywords
    WHEN check_xref_anomalies runs
    THEN verify the multiple section anomaly warning is triggered.
    """
    raw_data = (
        b"%PDF-1.4\n"
        b"xref\n"
        b"0 1\n"
        b"0000000010 00000 n\n"
        b"xref\n"
        b"1 1\n"
        b"0000000050 00000 n\n"
    )
    anomalies = check_xref_anomalies(raw_data)
    assert any("Multiple xref sections" in a for a in anomalies)

def test_check_xref_anomalies_out_of_bounds():
    """
    GIVEN a PDF payload with an xref entry pointing beyond the file length
    WHEN check_xref_anomalies runs
    THEN verify that an out-of-bounds warning is returned.
    """
    raw_data = (
        b"%PDF-1.4\n"
        b"xref\n"
        b"0 1\n"
        b"0000010000 00000 n\n"  # 10000 is way beyond the length of raw_data (~100 bytes)
        b"trailer\n"
    )
    anomalies = check_xref_anomalies(raw_data)
    assert any("Out-of-bounds xref offset" in a for a in anomalies)
