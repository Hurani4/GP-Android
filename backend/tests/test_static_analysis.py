import pytest
from backend.pentester.static_analysis import (StaticResult, analyze_static)


def test_static_result_defaults_are_independent():
    first = StaticResult()
    second = StaticResult()

    first.notes.append("Manifest unavailable")

    assert second.notes == []



def test_unimplemented_analyzer_does_not_report_clean_scan():
    with pytest.raises(NotImplementedError):
        analyze_static("sample.apk")
