import math
from collections import Counter

def calculate_stream_entropy(data: bytes) -> float:
    """
    Calculates the Shannon entropy of a given bytes stream.
    Entropy measures the randomness of the data:
      - 0.0 means completely uniform/monotonous data (e.g. all 0x00).
      - Close to 8.0 indicates high randomness/compression (e.g. encrypted or packed payloads).
      
    Args:
        data: Byte sequence representing the stream payload.
        
    Returns:
        The Shannon entropy as a float value between 0.0 and 8.0.
    """
    if not data:
        return 0.0

    length = len(data)
    counts = Counter(data)
    entropy = 0.0

    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)

    return entropy
