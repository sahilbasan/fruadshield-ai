"""Streamlit AppTest suite for Fraud Shield India UI."""

from __future__ import annotations

from io import BytesIO
from pathlib import Path
from unittest.mock import patch

from PIL import Image
from streamlit.testing.v1 import AppTest

from scam_analyzer import (
    ApiCallError,
    InvalidResponseError,
    MissingApiKeyError,
    ScamAnalysisResult,
)

APP_PATH = str(Path(__file__).resolve().parent.parent / "app.py")


def _make_png_bytes() -> bytes:
    buf = BytesIO()
    Image.new("RGB", (40, 40), color=(220, 60, 60)).save(buf, format="PNG")
    return buf.getvalue()


def test_initial_load_has_no_exceptions_and_shows_core_controls() -> None:
    at = AppTest.from_file(APP_PATH, default_timeout=10).run()
    assert not at.exception
    html_blob = "\n".join(h.value for h in at.html)
    assert "Fraud Shield India" in html_blob
    assert "1930" in html_blob
    assert len(at.text_area) == 1
    assert len(at.file_uploader) == 1
    assert at.button(key="check_button") is not None
    assert at.button(key="clear_button") is not None
    assert any("Digital arrest" in md.value for md in at.markdown)


def test_empty_submit_shows_calm_validation_error() -> None:
    at = AppTest.from_file(APP_PATH, default_timeout=10).run()
    at.button(key="check_button").click().run()
    assert not at.exception
    assert len(at.error) == 1
    assert "paste a message or attach a screenshot" in at.error[0].value.lower()


def test_missing_api_key_shows_calm_error() -> None:
    with patch(
        "scam_analyzer.load_api_key",
        side_effect=MissingApiKeyError("Missing key"),
    ):
        at = AppTest.from_file(APP_PATH, default_timeout=10).run()
        at.text_area(key="msg").set_value("Hello")
        at.button(key="check_button").click().run()
    assert not at.exception
    assert len(at.error) == 1
    assert "api key missing" in at.error[0].value.lower()


def test_sample_button_populates_text_area() -> None:
    at = AppTest.from_file(APP_PATH, default_timeout=10).run()
    at.button(key="sample_digital_arrest").click().run()
    assert not at.exception
    assert "Inspector Sharma from CBI" in at.text_area(key="msg").value


def test_scam_verdict_renders_red_card_highlights_and_helpline() -> None:
    mock_result = ScamAnalysisResult(
        verdict="SCAM",
        confidence=95,
        scam_type="digital arrest",
        red_flags=["digital arrest", "transfer Rs 80,000"],
        explanation=(
            "Real police never ask for money or conduct a digital arrest on a video call. "
            "This is a scam meant to frighten you."
        ),
        what_to_do=[
            "Hang up the call immediately.",
            "Do not transfer any money.",
            "Tell a family member right away.",
        ],
        never_do=["Never transfer money for verification."],
    )

    with (
        patch("scam_analyzer.load_api_key", return_value="dummy-key"),
        patch("scam_analyzer.analyze_submission", return_value=mock_result),
    ):
        at = AppTest.from_file(APP_PATH, default_timeout=10).run()
        at.text_area(key="msg").set_value(
            "Stay on video call for digital arrest and transfer Rs 80,000 now."
        )
        at.button(key="check_button").click().run()

    assert not at.exception
    html_blob = "\n".join(h.value for h in at.html)
    assert 'class="verdict v-scam"' in html_blob
    assert "95%" in html_blob
    assert "<mark>digital arrest</mark>" in html_blob
    assert "What to do right now" in html_blob
    assert "1930" in html_blob
    assert "cybercrime.gov.in" in html_blob
    assert any("1930" in code.value for code in at.code)


def test_suspicious_and_safe_verdict_cards() -> None:
    suspicious_result = ScamAnalysisResult(
        verdict="SUSPICIOUS",
        confidence=65,
        scam_type="KYC",
        red_flags=["update KYC tonight"],
        explanation="The message pushes you to act fast. Please check in your official bank app.",
        what_to_do=["Open your official bank app.", "Call your bank.", "Ignore the link."],
        never_do=["Never share your OTP."],
    )
    with (
        patch("scam_analyzer.load_api_key", return_value="dummy-key"),
        patch("scam_analyzer.analyze_submission", return_value=suspicious_result),
    ):
        at = AppTest.from_file(APP_PATH, default_timeout=10).run()
        at.text_area(key="msg").set_value("Please update KYC tonight.")
        at.button(key="check_button").click().run()

    assert not at.exception
    html_blob = "\n".join(h.value for h in at.html)
    assert 'class="verdict v-sus"' in html_blob
    assert "<mark>update KYC tonight</mark>" in html_blob

    safe_result = ScamAnalysisResult(
        verdict="SAFE",
        confidence=92,
        scam_type="other",
        red_flags=[],
        explanation="This looks like a normal alert. No links or money requests appear.",
        what_to_do=["Verify the transaction.", "Ignore if familiar.", "Call bank if unknown."],
        never_do=["Never share your PIN."],
    )
    with (
        patch("scam_analyzer.load_api_key", return_value="dummy-key"),
        patch("scam_analyzer.analyze_submission", return_value=safe_result),
    ):
        at.text_area(key="msg").set_value("Rs 450 debited at Swiggy.")
        at.button(key="check_button").click().run()

    assert not at.exception
    html_blob = "\n".join(h.value for h in at.html)
    assert 'class="verdict v-safe"' in html_blob
    assert "What to do right now" in html_blob
    assert "1930" in html_blob
    assert "cybercrime.gov.in" in html_blob


def test_screenshot_upload_and_check_another_button() -> None:
    mock_result = ScamAnalysisResult(
        verdict="SUSPICIOUS",
        confidence=70,
        scam_type="courier",
        red_flags=["pay customs fee"],
        explanation="Unexpected courier fee messages are often fake. Check on the official courier site.",
        what_to_do=["Do not pay yet.", "Check official site.", "Ask family."],
        never_do=["Never pay via random links."],
    )

    with (
        patch("scam_analyzer.load_api_key", return_value="dummy-key"),
        patch("scam_analyzer.analyze_submission", return_value=mock_result) as mocked,
    ):
        at = AppTest.from_file(APP_PATH, default_timeout=10).run()
        at.file_uploader[0].upload("scam_screen.png", _make_png_bytes()).run()
        at.button(key="check_button").click().run()

    assert not at.exception
    assert mocked.call_count == 1
    assert mocked.call_args.kwargs["image_bytes"] is not None

    at.button(key="check_another_button").click().run()
    assert not at.exception
    assert at.text_area(key="msg").value == ""
    assert not any('class="verdict v-sus"' in h.value for h in at.html)


def test_corrupt_upload_and_api_errors_handled_gracefully() -> None:
    at = AppTest.from_file(APP_PATH, default_timeout=10).run()
    at.file_uploader[0].upload("bad.png", b"corrupt-data").run()
    assert not at.exception
    assert len(at.warning) == 1

    with (
        patch("scam_analyzer.load_api_key", return_value="dummy-key"),
        patch(
            "scam_analyzer.analyze_submission",
            side_effect=ApiCallError("Could not reach the Gemini service."),
        ),
    ):
        at.text_area(key="msg").set_value("Some message")
        at.button(key="check_button").click().run()

    assert not at.exception
    assert len(at.error) == 1
    assert "Could not reach the Gemini service." in at.error[0].value

    with (
        patch("scam_analyzer.load_api_key", return_value="dummy-key"),
        patch(
            "scam_analyzer.analyze_submission",
            side_effect=InvalidResponseError("We received an unclear reply from the checker."),
        ),
    ):
        at.button(key="check_button").click().run()

    assert not at.exception
    assert "unclear reply" in at.error[0].value
