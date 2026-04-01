from shrike.detection.adapters import get_all_detectors


def test_all_detectors_load():
    """All available detectors should load without error."""
    detectors = get_all_detectors()
    assert len(detectors) >= 3
    for d in detectors:
        assert hasattr(d, "name")
        assert hasattr(d, "analyze_flow")
