import re
import zlib
import logging

logger = logging.getLogger(__name__)

def decode_ascii_hex(data: bytes) -> bytes:
    """
    Decodes an ASCIIHexDecode (/AHx) byte string.
    Removes whitespace, strips the trailing '>' if present,
    handles odd-length padding, and decodes hex pairs.
    """
    # Remove all whitespace characters
    clean = b"".join(data.split())
    if clean.endswith(b">"):
        clean = clean[:-1]
    
    # If the clean data is odd, append a trailing 0 as per PDF specification
    if len(clean) % 2 != 0:
        clean += b"0"
        
    try:
        return bytes.fromhex(clean.decode("ascii", errors="ignore"))
    except Exception as e:
        logger.debug("Failed to decode ASCIIHex bytes: %s", e)
        return data

def decompress_flate(data: bytes) -> bytes:
    """
    Decompresses a FlateDecode stream with zip-bomb protection.
    Limits output to 5MB (5,242,880 bytes).
    If it exceeds 5MB, output is discarded and a warning is logged.
    """
    try:
        decompressor = zlib.decompressobj()
        # Attempt to decompress with a strict 5MB limit
        result = decompressor.decompress(data, max_length=5242880)
        
        # If there is unconsumed input tail, it means we hit the max_length limit
        if decompressor.unconsumed_tail:
            logger.warning("Stream decompression exceeded 5MB size limit. Discarding output for zip-bomb protection.")
            return b""
            
        return result
    except Exception as e:
        logger.debug("Flate decompression failed: %s", e)
        raise e

def count_objects(raw: bytes) -> dict:
    """
    Counts PDF objects in raw data:
      - total: count of 'obj' declarations
      - js: count of '/JavaScript' or '/JS'
      - streams: count of 'stream' blocks
      - embedded: count of '/EmbeddedFile'
      - images: count of image XObjects (two-pass check)
      - actions: count of '/OpenAction' or '/AA'
      - uris: count of '/URI'
      - forms: count of '/AcroForm' or '/XFA'
      - encrypted: count of '/Encrypt'
    """
    objects = {
        "total": 0,
        "js": 0,
        "streams": 0,
        "embedded": 0,
        "images": 0,
        "actions": 0,
        "uris": 0,
        "forms": 0,
        "encrypted": 0,
    }
    
    objects["total"] = len(re.findall(rb"\d+\s+\d+\s+obj", raw))
    objects["js"] = len(re.findall(rb"/JavaScript|/JS\b", raw))
    objects["streams"] = len(re.findall(rb"stream\r?\n", raw))
    objects["embedded"] = len(re.findall(rb"/EmbeddedFile", raw))
    objects["actions"] = len(re.findall(rb"/OpenAction|/AA\b", raw))
    objects["uris"] = len(re.findall(rb"/URI\b", raw))
    objects["forms"] = len(re.findall(rb"/AcroForm|/XFA\b", raw))
    objects["encrypted"] = len(re.findall(rb"/Encrypt\b", raw))
    
    # ReDoS-safe two-pass check for image XObjects
    # Pass 1: Split raw data by '<<' dictionary starter
    blocks = raw.split(b"<<")
    images_count = 0
    for block in blocks:
        # Pass 2: Find the matching '>>' within this block
        end_idx = block.find(b">>")
        if end_idx != -1:
            dict_content = block[:end_idx]
            # Check if this dictionary belongs to an Image XObject
            if b"/XObject" in dict_content and b"/Image" in dict_content:
                if re.search(rb"/Subtype\s*/Image", dict_content):
                    images_count += 1
                    
    objects["images"] = images_count
    return objects

def extract_streams(raw: bytes) -> list[bytes]:
    """
    Extracts all stream payloads from the PDF file.
    Identifies if a stream is hex-encoded or compressed, decodes/decompresses it,
    and enforces a 5MB size limit on each decompressed stream.
    """
    streams = []
    # Match stream contents between stream\r?\n and endstream
    pattern = re.compile(rb"stream\r?\n(.*?)endstream", re.DOTALL)

    for m in pattern.finditer(raw):
        content = m.group(1)
        start_idx = m.start()
        
        # Extract preceding dictionary (up to 500 bytes prior) to check filters
        dict_part = raw[max(0, start_idx - 500):start_idx]
        
        # Decode ASCIIHex if specified
        if b"/ASCIIHexDecode" in dict_part or b"/AHx" in dict_part:
            content = decode_ascii_hex(content)
            
        # Decompress Flate if specified
        if b"/FlateDecode" in dict_part or b"/Fl" in dict_part:
            try:
                content = decompress_flate(content)
            except Exception:
                # Fallback to current content if zlib decompression fails
                pass
        else:
            # Fallback check if it looks like zlib compressed stream
            try:
                content = decompress_flate(content)
            except Exception:
                pass

        streams.append(content)

    return streams
