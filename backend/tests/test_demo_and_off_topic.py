"""Demo modu ve konu disi/eksik bilgi durumlarinin testleri."""

from app.llm.demo_client import DEMO_REQUIREMENTS, DEMO_TESTS, DEMO_THREATS, DemoClient
from app.pipeline.runner import OFF_TOPIC_MESSAGE, Pipeline
from app.schemas import AnalysisStatus
from tests.conftest import PROFILE_DESCRIPTION, FakeClient

# Demo modu en az 60 karakterlik aciklama ister; ornek aciklama buna gore uzatildi.
LONG_DESCRIPTION = PROFILE_DESCRIPTION + " Profil fotoğrafları sunucudaki bir klasöre yükleniyor."


def test_off_topic_is_rejected_with_fixed_message(kb):
    """Konu disi metinde hat tek cagrida durmali ve sabit ret mesajini vermeli (model mesaji yazmaz)."""
    client = FakeClient([{"status": "off_topic", "questions": [], "system": None}])
    result = Pipeline(client, kb).run("Bana mercimek çorbası tarifi verir misin?")
    assert result.status == AnalysisStatus.OFF_TOPIC
    assert result.message == OFF_TOPIC_MESSAGE
    assert result.threats == []
    assert client.responses == []  # hazir cevabin hepsi tuketildi: fazladan cagri yapilmadi


def test_demo_data_is_consistent():
    """Demo verisinde n. tehdit, n. gereksinim ve n. test birbirine karsilik gelmeli (ayni uzunlukta)."""
    assert len(DEMO_THREATS) == len(DEMO_REQUIREMENTS) == len(DEMO_TESTS)


def test_demo_full_analysis(kb):
    """Demo istemcisiyle tam analiz: tamamlanmali, kapsam boslugu ve izlenebilirlik sorunu olmamali."""
    result = Pipeline(DemoClient(delay_seconds=0), kb).run(LONG_DESCRIPTION)
    assert result.status == AnalysisStatus.COMPLETED, result.error
    assert len(result.threats) == len(DEMO_THREATS)
    assert result.validation.coverage_gaps == []
    assert result.validation.trace_issues == []
    assert result.stats.model == "demo"


def test_demo_off_topic_and_needs_info(kb):
    """Demo istemcisi: anahtar kelimesiz metin konu disi, kisa metin eksik bilgi sayilmali."""
    pipeline = Pipeline(DemoClient(delay_seconds=0), kb)
    assert pipeline.run("Bana mercimek çorbası tarifi ver").status == AnalysisStatus.OFF_TOPIC
    assert pipeline.run("Bir web uygulamam var, güvenli mi?").status == AnalysisStatus.NEEDS_INFO
