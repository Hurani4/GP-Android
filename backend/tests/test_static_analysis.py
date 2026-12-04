import zipfile
import pytest
import struct

from backend.pentester.static_analysis import (
    ManifestParseError,
    parse_axml_header,
)
from backend.pentester.static_analysis import (
    APKInspectionError,
    StaticResult,
    analyze_static,
    inspect_apk_structure,
)

from backend.pentester.static_analysis import (
    ManifestParseError,
    read_manifest_header,
)

def test_inspect_apk_structure(tmp_path):
    apk_path = tmp_path / "sample.apk"

    # Create a small ZIP file for testing.
    with zipfile.ZipFile(apk_path, "w") as archive:
        archive.writestr(
            "AndroidManifest.xml",
            b"placeholder"
        )

    result = inspect_apk_structure(apk_path)

    assert result["apk_name"] == "sample.apk"
    assert result["has_manifest"] == "yes"
    assert result["entry_count"] == "1"



def test_analyze_static_returns_metadata(tmp_path):
    """Check that static analysis returns APK metadata."""

    apk_path = tmp_path / "sample.apk"

    # Create a temporary APK-like ZIP archive.
    with zipfile.ZipFile(apk_path, "w") as archive:
        archive.writestr(
            "AndroidManifest.xml",
            b"placeholder"
        )

    # Run our main static analysis function.
    result = analyze_static(apk_path)

    # Verify the returned result.
    assert isinstance(result, StaticResult)

    # Verify the APK metadata.
    assert result.apk_metadata["has_manifest"] == "yes"

    # No vulnerability checks have been performed yet.
    assert result.findings == []
    assert result.coverage["M1"] == "not_checked"
    assert len(result.coverage) == 10



def test_reject_fake_apk(tmp_path):
    """Reject files that are not valid ZIP archives."""

    apk_path = tmp_path / "fake.apk"

    # Create a text file disguised as an APK.
    apk_path.write_bytes(b"This is not a real APK")

    # The analyzer should reject it.
    with pytest.raises(APKInspectionError):
        analyze_static(apk_path)


def test_reject_missing_manifest(tmp_path):
    """Reject an APK archive without AndroidManifest.xml."""

    apk_path = tmp_path / "missing_manifest.apk"

    # Create a ZIP archive without a manifest.
    with zipfile.ZipFile(apk_path, "w") as archive:
        archive.writestr(
            "classes.dex",
            b"placeholder"
        )

    # Verify that the manifest check rejects it.
    with pytest.raises(
        APKInspectionError,
        match="AndroidManifest.xml is missing"
    ):
        inspect_apk_structure(apk_path)


def test_reject_missing_file(tmp_path):
    """Reject an APK path that does not exist."""

    apk_path = tmp_path / "not_found.apk"

    # No file is created at this path.
    with pytest.raises(
        APKInspectionError,
        match="APK file not found"
    ):
        inspect_apk_structure(apk_path)


def test_parse_valid_axml_header():
    """Test a correctly structured binary XML header."""

    header = struct.pack("<HHI", 0x0003, 8, 64)

    result = parse_axml_header(header)

    assert result["chunk_type"] == 0x0003
    assert result["header_size"] == 8
    assert result["chunk_size"] == 64


def test_reject_invalid_axml_header():
    """Reject truncated or incorrectly typed AXML headers."""

    # Only two bytes instead of eight.
    with pytest.raises(ManifestParseError):
        parse_axml_header(b"\x03\x00")

    # Incorrect chunk type.
    wrong_type = struct.pack("<HHI", 0x0002, 8, 64)

    with pytest.raises(ManifestParseError):
        parse_axml_header(wrong_type)


def test_read_manifest_header(tmp_path):
    """Read a binary XML header from an APK-like archive."""

    apk_path = tmp_path / "sample.apk"

    # Create a synthetic 12-byte manifest.
    manifest_data = (
        struct.pack("<HHI", 0x0003, 8, 12)
        + b"TEST"
    )

    with zipfile.ZipFile(apk_path, "w") as archive:
        archive.writestr(
            "AndroidManifest.xml",
            manifest_data
        )

    result = read_manifest_header(apk_path)

    assert result["chunk_type"] == 0x0003
    assert result["header_size"] == 8
    assert result["chunk_size"] == 12


def test_reject_incorrect_manifest_size(tmp_path):
    """Reject a manifest with a mismatched declared size."""

    apk_path = tmp_path / "invalid.apk"

    # The header declares 64 bytes, but only 8 exist.
    invalid_data = struct.pack("<HHI", 0x0003, 8, 64)

    with zipfile.ZipFile(apk_path, "w") as archive:
        archive.writestr(
            "AndroidManifest.xml",
            invalid_data
        )

    with pytest.raises(
        ManifestParseError,
        match="declared size"
    ):
        read_manifest_header(apk_path)
