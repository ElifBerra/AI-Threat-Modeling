"""Semalarin (schemas/) dogrulama kurallarinin testleri."""

import pytest
from pydantic import ValidationError

from app.schemas import ExtractionResult, Level, RiskLevel, SecurityTest, SystemModel, ThreatDraft, risk_from
from tests.conftest import profile_system


def test_valid_system_model():
    """Gecerli sistem modeli sorunsuz yuklenmeli ve bilesene kimlikle ulasilabilmeli."""
    model = SystemModel.model_validate(profile_system())
    assert len(model.components) == 4
    assert model.component("C-03").name == "Node.js API"


def test_flow_to_unknown_component_is_rejected():
    """Var olmayan bilesene bagli veri akisi reddedilmeli."""
    data = profile_system()
    data["data_flows"][0]["target"] = "C-99"
    with pytest.raises(ValidationError):
        SystemModel.model_validate(data)


def test_duplicate_component_id_is_rejected():
    """Iki bilesen ayni kimligi tasiyamaz."""
    data = profile_system()
    data["components"][1]["id"] = "C-01"
    with pytest.raises(ValidationError):
        SystemModel.model_validate(data)


def test_unknown_component_type_is_rejected():
    """Tanimli olmayan bilesen turu (or. blockchain) reddedilmeli."""
    data = profile_system()
    data["components"][0]["type"] = "blockchain"
    with pytest.raises(ValidationError):
        SystemModel.model_validate(data)


def test_extraction_needs_questions_when_info_missing():
    """needs_info durumunda soru, ok durumunda sistem alani zorunlu."""
    with pytest.raises(ValidationError):
        ExtractionResult.model_validate({"status": "needs_info", "questions": []})
    with pytest.raises(ValidationError):
        ExtractionResult.model_validate({"status": "ok", "system": None})


def draft(**overrides) -> dict:
    """Gecerli bir tehdit taslagi sozlugu; testler istedikleri alani `overrides` ile degistirir."""
    base = {
        "component_id": "C-03",
        "stride": ["I", "E"],
        "title": "Başkasının profiline erişim",
        "description": "Profil ucu nesne sahipliğini kontrol etmiyor.",
        "cwe_ids": ["CWE-639"],
        "likelihood": "high",
        "impact": "high",
    }
    return base | overrides


def test_cwe_numbers_are_normalized():
    """"639", "cwe-79" ve tekrarlanan numaralar tek bicime ("CWE-639") getirilmeli, tekrarlar atilmali."""
    threat = ThreatDraft.model_validate(draft(cwe_ids=["639", "cwe-79", "CWE-639"]))
    assert threat.cwe_ids == ["CWE-639", "CWE-79"]


@pytest.mark.parametrize("cwe", ["CWE-", "CWE-abc", "XSS"])
def test_malformed_cwe_is_rejected(cwe):
    """Bicimi bozuk CWE degerleri reddedilmeli (model bu hatayla uyarilip duzeltir)."""
    with pytest.raises(ValidationError):
        ThreatDraft.model_validate(draft(cwe_ids=[cwe]))


def test_threat_without_stride_is_rejected():
    """Her tehdit en az bir STRIDE kategorisine bagli olmali."""
    with pytest.raises(ValidationError):
        ThreatDraft.model_validate(draft(stride=[]))


@pytest.mark.parametrize(
    ("likelihood", "impact", "risk"),
    [
        (Level.HIGH, Level.HIGH, RiskLevel.CRITICAL),
        (Level.HIGH, Level.MEDIUM, RiskLevel.HIGH),
        (Level.MEDIUM, Level.MEDIUM, RiskLevel.MEDIUM),
        (Level.LOW, Level.HIGH, RiskLevel.MEDIUM),
        (Level.LOW, Level.MEDIUM, RiskLevel.LOW),
    ],
)
def test_risk_matrix(likelihood, impact, risk):
    """Risk matrisi: olasilik ve etki puanlarinin toplami dogru risk seviyesini vermeli."""
    assert risk_from(likelihood, impact) == risk


def test_gherkin_rendering():
    """Gherkin metni: ilk adim anahtar kelimeyle, sonrakiler "Ve" ile baslamali."""
    test = SecurityTest(
        id="TC-01",
        threat_id="T-01",
        requirement_id="G-01",
        title="Başka kullanıcının profili okunamaz",
        objective="Nesne düzeyinde yetkilendirmeyi doğrulamak",
        given=["A ve B kullanıcıları kayıtlı", "A oturum açmış"],
        when=["A, B'nin profil kimliğiyle istek gönderir"],
        then=["Sunucu 403 döner", "B'nin verisi cevapta yer almaz"],
        risk_checked="IDOR ile veri ifşası",
    )
    assert test.gherkin().splitlines() == [
        "Senaryo: Başka kullanıcının profili okunamaz",
        "  Diyelim ki A ve B kullanıcıları kayıtlı",
        "  Ve A oturum açmış",
        "  Eğer ki A, B'nin profil kimliğiyle istek gönderir",
        "  O zaman Sunucu 403 döner",
        "  Ve B'nin verisi cevapta yer almaz",
    ]
