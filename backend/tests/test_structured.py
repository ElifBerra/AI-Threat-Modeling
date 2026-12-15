"""`generate()` fonksiyonunun (JSON iste, doğrula, hata varsa tekrar sor) testleri."""

import pytest

from app.llm.structured import StageError, Usage, extract_json, generate
from app.schemas import RequirementGeneration
from tests.conftest import FakeClient


def test_extract_json_ignores_code_fences():
    """Model JSON'u ```json çitleriyle sarsa bile içindeki JSON çıkarılabilmeli."""
    assert extract_json('```json\n{"a": 1}\n```') == {"a": 1}


def test_retry_after_invalid_json():
    """İlk cevap JSON değilse model hatayla uyarılıp yeniden sorulmalı; ikinci cevap kabul edilmeli."""
    client = FakeClient(["bu json değil", {"requirements": [{"threat_id": "T-01", "text": "x"}]}])
    usage = Usage()
    result = generate(client, usage, "aşama", "sys", "istem", RequirementGeneration)
    assert result.requirements[0].threat_id == "T-01"
    assert usage.calls == 2 and usage.retries == 1
    # İkinci çağrının son mesajı, modele hataları gösteren düzeltme isteği olmalı.
    assert "Hatalar" in client.calls[1][-1]["content"]


def test_hard_check_failure_raises_after_retries():
    """Zorunlu (hard) kontrol tüm denemelerde başarısızsa aşama StageError ile durmalı."""
    bad = {"requirements": [{"threat_id": "T-09", "text": "x"}]}
    client = FakeClient([bad, bad, bad])  # ilk deneme + 2 yeniden deneme

    def hard(gen):
        return ["bilinmeyen tehdit"] if gen.requirements[0].threat_id != "T-01" else []

    with pytest.raises(StageError) as error:
        generate(client, Usage(), "gereksinim", "sys", "istem", RequirementGeneration, hard_check=hard, max_retries=2)
    assert error.value.stage == "gereksinim"


def test_soft_check_failure_returns_last_valid_result():
    """Tercihli (soft) kontrol düzelmezse hata verilmemeli; son geçerli sonuç kabul edilmeli."""
    payload = {"requirements": [{"threat_id": "T-01", "asvs_id": "9.9.9", "text": "x"}]}
    client = FakeClient([payload, payload])
    result = generate(
        client, Usage(), "gereksinim", "sys", "istem", RequirementGeneration,
        soft_check=lambda gen: ["asvs yok"], max_retries=1,
    )
    assert result.requirements[0].asvs_id == "9.9.9"
