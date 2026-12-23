"""`generate()` fonksiyonunun (JSON iste, dogrula, hata varsa tekrar sor) testleri."""

import pytest

from app.llm.structured import StageError, Usage, extract_json, generate
from app.schemas import RequirementGeneration
from tests.conftest import FakeClient


def test_extract_json_ignores_code_fences():
    """Model JSON'u ```json citleriyle sarsa bile icindeki JSON cikarilabilmeli."""
    assert extract_json('```json\n{"a": 1}\n```') == {"a": 1}


def test_retry_after_invalid_json():
    """Ilk cevap JSON degilse model hatayla uyarilip yeniden sorulmali; ikinci cevap kabul edilmeli."""
    client = FakeClient(["bu json değil", {"requirements": [{"threat_id": "T-01", "text": "x"}]}])
    usage = Usage()
    result = generate(client, usage, "aşama", "sys", "istem", RequirementGeneration)
    assert result.requirements[0].threat_id == "T-01"
    assert usage.calls == 2 and usage.retries == 1
    # Ikinci cagrinin son mesaji, modele hatalari gosteren duzeltme istegi olmali.
    assert "Hatalar" in client.calls[1][-1]["content"]


def test_hard_check_failure_raises_after_retries():
    """Zorunlu (hard) kontrol tum denemelerde basarisizsa asama StageError ile durmali."""
    bad = {"requirements": [{"threat_id": "T-09", "text": "x"}]}
    client = FakeClient([bad, bad, bad])  # ilk deneme + 2 yeniden deneme

    def hard(gen):
        return ["bilinmeyen tehdit"] if gen.requirements[0].threat_id != "T-01" else []

    with pytest.raises(StageError) as error:
        generate(client, Usage(), "gereksinim", "sys", "istem", RequirementGeneration, hard_check=hard, max_retries=2)
    assert error.value.stage == "gereksinim"


def test_soft_check_failure_returns_last_valid_result():
    """Tercihli (soft) kontrol duzelmezse hata verilmemeli; son gecerli sonuc kabul edilmeli."""
    payload = {"requirements": [{"threat_id": "T-01", "asvs_id": "9.9.9", "text": "x"}]}
    client = FakeClient([payload, payload])
    result = generate(
        client, Usage(), "gereksinim", "sys", "istem", RequirementGeneration,
        soft_check=lambda gen: ["asvs yok"], max_retries=1,
    )
    assert result.requirements[0].asvs_id == "9.9.9"
