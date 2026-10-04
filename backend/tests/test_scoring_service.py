from services.scoring_service import calculate_script_security_score


def test_script_security_score_none():
    result = calculate_script_security_score({
        "risk": "none"
    })

    assert result == 100


def test_script_security_score_review():
    result = calculate_script_security_score({
        "risk": "review"
    })

    assert result == 70


def test_script_security_score_suspicious():
    result = calculate_script_security_score({
        "risk": "suspicious"
    })

    assert result == 30