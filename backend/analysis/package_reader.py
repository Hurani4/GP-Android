# validates a file is a real APK (proper ZIP, contains AndroidManifest.xml, not corrupted), computes its SHA-256, lists its contents.
import hashlib # 	Calculates the SHA-256 hash of the APK
import io # Provides file-position constants such as SEEK_END
import zipfile # Opens and inspects the APK archive

from dataclasses import dataclass # Creates a structured object for the results
from typing import BinaryIO # Indicates that a function expects a binary file-like object

# Maximum size allowed by our scanner
MB = 1024 * 1024

MAX_APK_SIZE = 50 * MB # Maximum size of the uploaded APK itself
MAX_ENTRY_SIZE = 200 * MB # Maximum uncompressed size of one file inside the APK
MAX_TOTAL_SIZE = 500 * MB # Maximum combined uncompressed size of all files inside the APK
MAX_ENTRIES = 20_000 # Maximum number of files inside the APK


class InvalidAPKError(ValueError):
    """Raised when an APK fails validation."""

@dataclass(frozen=True)
class APKInfo:
    size_bytes: int
    sha256: str
    entry_count: int


def check_upload(file: BinaryIO, filename: str) -> int:
    # Check 1: File extension
    if not filename.lower().endswith('.apk'):
        raise InvalidAPKError("File must end with .apk")

    # Check 2: File size
    file.seek(0, io.SEEK_END)
    size = file.tell()

    if size == 0:
        raise InvalidAPKError("Uploaded file is empty")

    if size > MAX_APK_SIZE:
        raise InvalidAPKError("Uploaded file is too large, it exceeds 50 MB")

    # Check 3: ZIP header
    file.seek(0)
    if file.read(4) != b'PK\x03\x04':
        raise InvalidAPKError("Invalid APK archive header")

    # Reset position for future operations
    file.seek(0)

    return size