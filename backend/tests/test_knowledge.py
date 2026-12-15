"""Bilgi tabanı (CWE/ASVS) ve STRIDE kural tabanının testleri."""

from pathlib import Path

from app.knowledge.base import KnowledgeBase, normalize_asvs_id
from app.knowledge.stride_rules import STRIDE_RULES, expected_pairs
from app.schemas import ComponentType, Stride, SystemModel
from tests.conftest import profile_system


def test_cwe_list_is_loaded(kb):
    """CWE listesi okunmalı; var olan numara bulunmalı, olmayan bulunmamalı."""
    assert kb.has_cwe("CWE-639")
    assert kb.cwe["CWE-307"].name == "Improper Restriction of Excessive Authentication Attempts"
    assert not kb.has_cwe("CWE-99999")


def test_asvs_list_is_loaded(kb):
    """ASVS listesi okunmalı; farklı yazımlar (V8.2.1, v5.0.0-8.2.1) aynı maddeyi bulmalı."""
    assert kb.ready
    assert kb.find_asvs("8.2.1").text == "Test requirement B1"
    assert kb.find_asvs("V8.2.1") is not None
    assert kb.find_asvs("v5.0.0-8.2.1") is not None
    assert kb.find_asvs("16.3.1").section_id == "16.3"
    assert kb.find_asvs("8.9.9") is None


def test_asvs_sections_are_sorted_numerically(kb):
    """Bölümler sayısal sıralanmalı (6.3, 8.2, 16.3): metin sıralamasında 16 önce gelirdi."""
    assert [s[0] for s in kb.asvs_sections()] == ["6.3", "8.2", "16.3"]
    assert len(kb.asvs_in_section("8.2")) == 2


def test_missing_files_give_empty_base(tmp_path: Path):
    """CSV dosyaları yoksa bilgi tabanı boş ve hazır değil olmalı (API bu durumda 503 döner)."""
    kb = KnowledgeBase.load(tmp_path)
    assert not kb.ready


def test_normalize_asvs_id():
    """ASVS numarası boşluk, V öneki ve sürüm öneki temizlenerek tek biçime getirilmeli."""
    assert normalize_asvs_id(" V1.2.5 ") == "1.2.5"
    assert normalize_asvs_id("v5.0.0-1.2.5") == "1.2.5"


def test_every_component_type_has_rules():
    """Her bileşen türü için STRIDE kuralı tanımlı olmalı (yeni tür eklenip kuralı unutulmasın)."""
    assert set(STRIDE_RULES) == set(ComponentType)


def test_expected_pairs_follow_component_types():
    """Beklenen çiftler bileşen türüne uymalı: kullanıcı için S ve R var, D yok; API için 6 çift."""
    pairs = expected_pairs(SystemModel.model_validate(profile_system()))
    assert ("C-01", Stride.SPOOFING) in pairs
    assert ("C-01", Stride.DENIAL_OF_SERVICE) not in pairs
    assert sum(1 for cid, _ in pairs if cid == "C-03") == 6
    # Kullanıcı 2 + arayüz 4 + API 6 + veritabanı 4 çift.
    assert len(pairs) == 2 + 4 + 6 + 4
