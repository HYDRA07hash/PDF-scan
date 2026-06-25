import zlib
from pdfscan_core.analyzer.objects import count_objects, extract_streams, decode_ascii_hex

def test_count_objects_minimal(minimal_pdf: bytes):
    """
    GIVEN a minimal valid PDF
    WHEN counting object types
    THEN verify total objects, streams, forms, and image counts are correct.
    """
    objs = count_objects(minimal_pdf)
    assert objs["total"] == 3
    assert objs["streams"] == 0
    assert objs["images"] == 0
    assert objs["js"] == 0

def test_hex_stream_decoding():
    """
    GIVEN a raw byte payload that is hex encoded
    WHEN decode_ascii_hex helper is executed
    THEN verify that the output matches the decoded characters.
    """
    hex_data = b"48656c6c6f20576f726c64"  # "Hello World" in hex
    decoded = decode_ascii_hex(hex_data)
    assert decoded == b"Hello World"
    
    # Check with trailing brackets and spaces
    hex_data_with_bracket = b"48656c6c6f20576f726c64 >"
    decoded_bracket = decode_ascii_hex(hex_data_with_bracket)
    assert decoded_bracket == b"Hello World"

def test_extract_streams_zip_bomb_protection():
    """
    GIVEN a stream containing heavily compressed recursive data (zip bomb simulation)
    WHEN decompressing streams
    THEN verify that decompression is truncated and output is discarded (empty bytes returned).
    """
    # Create stream content that expands to > 5MB
    large_block = b"A" * (6 * 1024 * 1024)  # 6MB of 'A'
    compressed = zlib.compress(large_block)
    
    # Embed compressed data in PDF stream syntax
    raw_pdf_stream = (
        b"1 0 obj\n"
        b"<< /Length " + str(len(compressed)).encode() + b" /Filter /FlateDecode >>\n"
        b"stream\n" + compressed + b"\nendstream\n"
        b"endobj\n"
    )
    
    streams = extract_streams(raw_pdf_stream)
    assert len(streams) == 1
    # Decompressed stream should return empty bytes because it exceeded the 5MB limit
    assert streams[0] == b""
