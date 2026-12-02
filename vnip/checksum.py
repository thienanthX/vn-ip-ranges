import hashlib
import re

_MD5 = re.compile(r"\b([0-9a-fA-F]{32})\b")


class ChecksumError(Exception):
    pass


def verify_md5(data: bytes, md5_text: str) -> None:
    match = _MD5.search(md5_text)
    if not match:
        raise ChecksumError("no MD5 digest found in checksum file")
    expected = match.group(1).lower()
    actual = hashlib.md5(data).hexdigest()
    if actual != expected:
        raise ChecksumError(f"MD5 mismatch: expected {expected}, got {actual}")
