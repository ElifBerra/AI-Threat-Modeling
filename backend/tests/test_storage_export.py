"""Veritabani kaydi ve rapor ciktilarinin (Markdown, PDF) testleri."""

from pathlib import Path

import pytest

from app.export.markdown import to_markdown
from app.pipeline.runner import Pipeline
from app.schemas import AnalysisResult, AnalysisStatus, RunStats
from app.storage import AnalysisStore, make_title
from tests.conftest import PROFILE_DESCRIPTION, FakeClient
from tests.test_pipeline import FIRST_THREATS, MISSING_THREATS, profile_system, requirements_payload, scenarios_payload


def completed_result(kb) -> AnalysisResult:
    """Sahte modelle tam bir analiz calistirip sonucunu dondurur (diger testler de bunu kullanir)."""
    client = FakeClient(
        [
            {"status": "ok", "system": profile_system()},
            FIRST_THREATS,
            MISSING_THREATS,
            requirements_payload([f"T-{i:02d}" for i in range(1, 9)]),
            scenarios_payload([f"G-{i:02d}" for i in range(1, 9)]),
        ]
    )
    return Pipeline(client, kb).run(PROFILE_DESCRIPTION)


def test_store_round_trip(tmp_path, kb):
    """Kaydet -> oku: veri bozulmadan geri gelmeli; listeleme ve silme calismali."""
    store = AnalysisStore(str(tmp_path / "db" / "app.db"))
    saved = store.save(completed_result(kb))
    loaded = store.get(saved.id)

    assert loaded.threats == saved.threats
    assert loaded.tests[0].gherkin() == saved.tests[0].gherkin()
    assert [item.id for item in store.list()] == [saved.id]
    assert store.delete(saved.id)
    assert store.get(saved.id) is None


def test_title_is_shortened():
    """Baslik ilk dolu satirdan uretilmeli; cok uzun metin 70 karaktere kisaltilmali."""
    assert make_title("\n  Kısa başlık\nikinci satır") == "Kısa başlık"
    assert len(make_title("x" * 200)) == 70


def test_markdown_report_contains_chain(tmp_path, kb):
    """Markdown raporu izlenebilirlik tablosunu, Gherkin bloklarini, reddedilen CWE'yi ve uyariyi icermeli."""
    analysis = AnalysisStore(str(tmp_path / "app.db")).save(completed_result(kb))
    report = to_markdown(analysis)

    assert "## İzlenebilirlik tablosu" in report
    assert "| Node.js API | T-03 | G-03 |" in report
    assert "```gherkin" in report
    assert "Diyelim ki Ön koşul" in report
    assert "CWE-99999" in report
    assert "uzman incelemesinden" in report


def test_markdown_for_needs_info(tmp_path):
    """Eksik bilgi durumundaki kisa rapor sorulari listelemeli."""
    result = AnalysisResult(
        status=AnalysisStatus.NEEDS_INFO,
        description="Bir uygulama",
        questions=["Veritabanı var mı?"],
        stats=RunStats(model="m"),
    )
    analysis = AnalysisStore(str(tmp_path / "app.db")).save(result)
    assert "- Veritabanı var mı?" in to_markdown(analysis)


def test_pdf_report_is_generated(tmp_path, kb):
    """PDF uretilebilmeli (gecerli PDF basligi ve makul boyut). DejaVu yazi tipleri yoksa test atlanir."""
    pytest.importorskip("reportlab")
    from app.export.pdf import to_pdf

    font_dir = "/usr/share/fonts/truetype/dejavu"
    if not Path(font_dir, "DejaVuSans.ttf").exists():
        pytest.skip("DejaVu yazı tipleri yüklü değil")
    analysis = AnalysisStore(str(tmp_path / "app.db")).save(completed_result(kb))
    content = to_pdf(analysis, font_dir)

    assert content.startswith(b"%PDF")
    assert len(content) > 5000
