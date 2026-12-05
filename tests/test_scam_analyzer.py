"""Unit tests for pure logic and Gemini integration helpers in scam_analyzer."""

from __future__ import annotations

from io import BytesIO
from pathlib import Path
import sys
from types import ModuleType, SimpleNamespace

from PIL import Image
import pytest

import scam_analyzer
from scam_analyzer import (
    DEFAULT_MODEL,
    FALLBACK_MODELS,
    SCAM_TYPE_GUIDE,
    ApiCallError,
    InvalidInputError,
    InvalidResponseError,
    MissingApiKeyError,
    ScamAnalysisSchema,
    _load_dotenv_file,
    analyze_submission,
    highlight_red_flags,
    highlight_red_flags_html,
    load_api_key,
    parse_scam_response,
    validate_and_load_image,
)


def _make_png_bytes(color: tuple[int, int, int] = (20, 90, 180)) -> bytes:
    buf = BytesIO()
    Image.new("RGB", (32, 32), color=color).save(buf, format="PNG")
    return buf.getvalue()


def _install_fake_google_genai(monkeypatch: pytest.MonkeyPatch, captured: dict[str, object] | None = None) -> None:
    class FakeConfig:
        def __init__(self, **kwargs: object) -> None:
            if captured is not None:
                captured["config"] = kwargs

    fake_google = ModuleType("google")
    fake_genai = ModuleType("google.genai")
    fake_types = ModuleType("google.genai.types")
    fake_types.GenerateContentConfig = FakeConfig  # type: ignore[attr-defined]
    fake_genai.types = fake_types  # type: ignore[attr-defined]
    fake_google.genai = fake_genai  # type: ignore[attr-defined]

    monkeypatch.setitem(sys.modules, "google", fake_google)
    monkeypatch.setitem(sys.modules, "google.genai", fake_genai)
    monkeypatch.setitem(sys.modules, "google.genai.types", fake_types)


def test_default_models_and_guide() -> None:
    assert DEFAULT_MODEL == "gemini-3.8-flash"
    assert FALLBACK_MODELS == ("gemini-3.8-flash", "gemini-3.5-flash-lite")
    assert len(SCAM_TYPE_GUIDE) == 6


def test_parse_valid_scam_json() -> None:
    raw = """
    {
      "verdict": "SCAM",
      "confidence": 94,
      "scam_type": "digital arrest",
      "red_flags": ["digital arrest", "WhatsApp video call", "transfer Rs 45,000"],
      "explanation": "Real police never conduct arrests or verification on video calls. This message tries to scare you into sending money quickly.",
      "what_to_do": [
        "Hang up the call immediately.",
        "Tell a trusted family member.",
        "Report on cybercrime.gov.in or call 1930."
      ],
      "never_do": [
        "Never transfer money for verification.",
        "Never share Aadhaar or bank details on video calls."
      ]
    }
    """
    result = parse_scam_response(raw)
    assert result.verdict == "SCAM"
    assert result.confidence == 94
    assert result.scam_type == "digital arrest"
    assert result.red_flags == ["digital arrest", "WhatsApp video call", "transfer Rs 45,000"]
    assert len(result.what_to_do) == 3
    assert len(result.never_do) == 2


def test_parse_strips_markdown_fences_and_extra_text() -> None:
    raw = """Here is the result:
    ```json
    {
      "verdict": "suspicious",
      "confidence": "72%",
      "scam_type": "kyc",
      "red_flags": ["blocked today"],
      "explanation": "Urgent threats to block your account are a common trick. Verify in your official bank app.",
      "what_to_do": ["Open your official bank app."],
      "never_do": ["Never click unknown short links."]
    }
    ```
    """
    result = parse_scam_response(raw)
    assert result.verdict == "SUSPICIOUS"
    assert result.confidence == 72
    assert result.scam_type == "KYC"
    assert result.red_flags == ["blocked today"]
    assert len(result.what_to_do) == 3
    assert result.never_do == ["Never click unknown short links."]


def test_rule4_unsure_never_safe() -> None:
    low_conf_safe = """
    {
      "verdict": "SAFE",
      "confidence": 60,
      "scam_type": "other",
      "red_flags": [],
      "explanation": "Could not confirm the sender completely. Check carefully before replying.",
      "what_to_do": ["Verify the sender.", "Wait before clicking.", "Ask family."],
      "never_do": ["Never share OTPs."]
    }
    """
    assert parse_scam_response(low_conf_safe).verdict == "SUSPICIOUS"

    flagged_safe = """
    {
      "verdict": "SAFE",
      "confidence": 92,
      "scam_type": "other",
      "red_flags": ["click bit.ly link"],
      "explanation": "Looks mostly normal. One short link appears.",
      "what_to_do": ["Check sender.", "Avoid link.", "Ask bank."],
      "never_do": ["Never share PIN."]
    }
    """
    assert parse_scam_response(flagged_safe).verdict == "SUSPICIOUS"

    unknown_verdict = """
    {
      "verdict": "UNCERTAIN",
      "confidence": 50,
      "scam_type": "parcel",
      "red_flags": [],
      "explanation": "Needs verification. Call official courier support.",
      "what_to_do": ["Check tracking directly."],
      "never_do": ["Never pay unknown fees."]
    }
    """
    parsed = parse_scam_response(unknown_verdict)
    assert parsed.verdict == "SUSPICIOUS"
    assert parsed.scam_type == "courier"


def test_genuine_safe_stays_safe() -> None:
    raw = """
    {
      "verdict": "SAFE",
      "confidence": 91,
      "scam_type": "other",
      "red_flags": [],
      "explanation": "This looks like a standard bank debit notification. It does not ask you to click a link or share any PIN.",
      "what_to_do": [
        "Check if you recognize the payment.",
        "If you did not make it, call your bank's official helpline.",
        "No other action is needed if the payment was yours."
      ],
      "never_do": ["Never share your OTP or UPI PIN with anyone."]
    }
    """
    result = parse_scam_response(raw)
    assert result.verdict == "SAFE"
    assert result.confidence == 91
    assert result.red_flags == []


@pytest.mark.parametrize("bad_text", ["", "   ", "Sorry, I cannot help.", "{not valid json}"])
def test_invalid_json_raises_friendly_error(bad_text: str) -> None:
    with pytest.raises(InvalidResponseError):
        parse_scam_response(bad_text)


def test_highlight_red_flags_escapes_markdown_and_avoids_overlaps() -> None:
    msg = "URGENT: Your [SBI] KYC is suspended! Pay $50 at http://bit.ly/x or call now."
    highlighted, unmatched = highlight_red_flags(
        msg,
        ["[SBI] KYC is suspended", "KYC", "http://bit.ly/x", "not in text"],
        verdict="SCAM",
    )
    assert ":red-background[**\\[SBI\\] KYC is suspended**]" in highlighted
    assert ":red-background[**http\\://bit.ly/x**]" in highlighted
    assert "\\$50" in highlighted
    assert unmatched == ["not in text"]


def test_highlight_red_flags_html_escapes_tags_and_avoids_mark_corruption() -> None:
    msg = "Do not mark <script>alert(1)</script> SBI KYC blocked mark"
    highlighted, unmatched = highlight_red_flags_html(
        msg,
        ["SBI KYC blocked", "KYC", "mark", "missing phrase"],
    )
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in highlighted
    assert "<mark>SBI KYC blocked</mark>" in highlighted
    assert "<mark>mark</mark>" in highlighted
    assert "<<mark>" not in highlighted
    assert unmatched == ["missing phrase"]


def test_validate_and_load_image_rejects_corrupt_bytes() -> None:
    img = validate_and_load_image(_make_png_bytes())
    assert img.mode == "RGB"
    assert img.size == (32, 32)

    with pytest.raises(InvalidInputError):
        validate_and_load_image(b"not-an-image")


def test_load_dotenv_file_and_missing_key(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text('TEST_SHIELD_KEY="abc123"\n', encoding="utf-8")
    monkeypatch.delenv("TEST_SHIELD_KEY", raising=False)
    assert _load_dotenv_file(env_file) is True
    assert scam_analyzer.os.environ["TEST_SHIELD_KEY"] == "abc123"

    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.setattr(scam_analyzer, "_load_dotenv_file", lambda *_, **__: False)
    with pytest.raises(MissingApiKeyError):
        load_api_key()


def test_analyze_submission_requires_text_or_image() -> None:
    with pytest.raises(InvalidInputError):
        analyze_submission("   ", None, api_key="dummy-key")


def test_analyze_submission_with_mock_google_genai(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, object] = {}
    _install_fake_google_genai(monkeypatch, captured)

    class FakeModels:
        def generate_content(self, *, model: str, contents: list[object], config: object) -> object:
            captured["model"] = model
            captured["contents"] = contents
            return SimpleNamespace(
                text='{"verdict": "SCAM", "confidence": 96, "scam_type": "job", '
                '"red_flags": ["pay Rs 1000 deposit"], '
                '"explanation": "Real jobs never ask you to pay money first. This is a common prepaid task scam.", '
                '"what_to_do": ["Stop replying.", "Block the number.", "Report at cybercrime.gov.in or call 1930."], '
                '"never_do": ["Never pay fees for a job."]}'
            )

    fake_client = SimpleNamespace(models=FakeModels())
    result = analyze_submission(
        "Earn Rs 5000 daily! Just pay Rs 1000 deposit first.",
        image_bytes=_make_png_bytes(),
        api_key="test-key-never-logged",
        client=fake_client,
    )

    assert captured["model"] == "gemini-3.8-flash"
    assert result.verdict == "SCAM"
    assert result.scam_type == "job"
    assert len(captured["contents"]) == 2  # type: ignore[arg-type]
    assert isinstance(captured["contents"][0], Image.Image)  # type: ignore[index]
    cfg = captured["config"]
    assert cfg["response_mime_type"] == "application/json"  # type: ignore[index]
    assert cfg["response_schema"] is ScamAnalysisSchema  # type: ignore[index]


def test_analyze_submission_falls_back_on_transient_error_and_stops_on_auth(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_fake_google_genai(monkeypatch)
    monkeypatch.delenv("GEMINI_MODEL", raising=False)
    tried_models: list[str] = []

    class BusyError(Exception):
        code = 503

    class FallbackModels:
        def generate_content(self, *, model: str, **_: object) -> object:
            tried_models.append(model)
            if model == "gemini-3.8-flash":
                raise BusyError("503 service unavailable")
            return SimpleNamespace(
                text='{"verdict": "SUSPICIOUS", "confidence": 65, "scam_type": "other", '
                '"red_flags": ["act now"], '
                '"explanation": "Be cautious. Verify independently.", '
                '"what_to_do": ["Wait.", "Verify.", "Ask family."], '
                '"never_do": ["Never share OTP."]}'
            )

    res = analyze_submission(
        "Act now or else!",
        api_key="ok-key",
        client=SimpleNamespace(models=FallbackModels()),
    )
    assert tried_models == ["gemini-3.8-flash", "gemini-3.5-flash-lite"]
    assert res.verdict == "SUSPICIOUS"

    auth_attempts: list[str] = []

    class AuthError(Exception):
        code = 401

    class AuthFailModels:
        def generate_content(self, *, model: str, **_: object) -> object:
            auth_attempts.append(model)
            raise AuthError("API key not valid: secret-key")

    with pytest.raises(ApiCallError) as exc_info:
        analyze_submission(
            "Test text",
            api_key="secret-key",
            client=SimpleNamespace(models=AuthFailModels()),
        )
    assert auth_attempts == ["gemini-3.8-flash"]
    assert "api key" in str(exc_info.value).lower()
    assert "secret-key" not in str(exc_info.value)
