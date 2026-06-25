import os
from pdfscan_core.analyzer.entropy import calculate_stream_entropy

def test_calculate_entropy_empty():
    """
    GIVEN empty byte data
    WHEN calculating Shannon entropy
    THEN verify that the result is 0.0.
    """
    entropy = calculate_stream_entropy(b"")
    assert entropy == 0.0

def test_calculate_entropy_low():
    """
    GIVEN repetitive or uniform data (monotonous bytes)
    WHEN calculating Shannon entropy
    THEN verify that the result is extremely low.
    """
    uniform_data = b"A" * 1000
    entropy = calculate_stream_entropy(uniform_data)
    # Since there's only one byte value, entropy must be 0.0
    assert entropy == 0.0

def test_calculate_entropy_high():
    """
    GIVEN highly random or pseudo-random byte sequences
    WHEN calculating Shannon entropy
    THEN verify that the result is high (approaching 8.0).
    """
    # Generate 10000 random bytes
    random_bytes = os.urandom(10000)
    entropy = calculate_stream_entropy(random_bytes)
    # Random bytes should have entropy very close to 8.0, certainly > 7.0
    assert entropy > 7.0
