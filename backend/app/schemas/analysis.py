"""Bir analizin tamamini ve yardimci kayit turlerini tanimlayan semalar."""

from datetime import datetime
from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field

from app.schemas.requirement import Requirement
from app.schemas.security_test import SecurityTest
from app.schemas.system_model import SystemModel
from app.schemas.threat import NotApplicable, Stride, Threat


class AnalysisStatus(str, Enum):
    """Analizin sonuc durumu."""

    COMPLETED = "completed"  # tum asamalar bitti
    NEEDS_INFO = "needs_info"  # tanim yetersiz, kullaniciya soru soruldu
    OFF_TOPIC = "off_topic"  # metin yazilim guvenligiyle ilgisiz
    FAILED = "failed"  # bir asama duzeltilemeyen hatayla durdu


class CoverageGap(BaseModel):
    """Kural tabaninin zorunlu tuttugu ama ne tehdit ne "uygulanamaz" gerekcesiyle karsilanmamis cift."""

    component_id: str
    stride: Stride


class RejectedReference(BaseModel):
    """Resmi listede bulunamadigi icin sonuctan cikarilan CWE veya ASVS numarasi (modelin uydurmasi)."""

    source_id: str  # numarayi yazan tehdit/gereksinim (T-xx veya G-xx)
    kind: Literal["cwe", "asvs"]
    value: str  # modelin yazdigi numara


# Izlenebilirlik kontrolunun bulabilecegi sorun turleri.
TraceIssueKind = Literal[
    "broken_reference",  # var olmayan bir kimlige bagli kayit
    "threat_without_requirement",  # gereksinimi olmayan tehdit
    "threat_without_test",  # testi olmayan tehdit
    "requirement_without_test",  # testi olmayan gereksinim
]


class TraceIssue(BaseModel):
    kind: TraceIssueKind
    ref: str  # sorunlu kaydin kimligi
    message: str  # kullaniciya gosterilen aciklama


class Validation(BaseModel):
    """Kod tarafindan yapilan tum dogrulamalarin sonuclari (rapordaki "Dogrulama" bolumu)."""

    coverage_gaps: list[CoverageGap] = Field(default_factory=list)
    not_applicable: list[NotApplicable] = Field(default_factory=list)
    rejected_references: list[RejectedReference] = Field(default_factory=list)
    trace_issues: list[TraceIssue] = Field(default_factory=list)


class RunStats(BaseModel):
    """Calisma istatistikleri: sure, token tuketimi, model cagri ve yeniden deneme sayisi."""

    model: str
    duration_seconds: float = 0.0
    input_tokens: int = 0
    output_tokens: int = 0
    calls: int = 0
    retries: int = 0


class AnalysisResult(BaseModel):
    """Pipeline'in urettigi sonuc (henuz veritabani kimligi yok)."""

    status: AnalysisStatus
    description: str  # kullanicinin yazdigi sistem tanimi
    questions: list[str] = Field(default_factory=list)  # needs_info durumunda sorulan sorular
    message: str | None = None  # off_topic durumunda gosterilen sabit mesaj
    error: str | None = None  # failed durumunda hata metni
    failed_stage: str | None = None  # failed durumunda hangi asamada durdugu
    system: SystemModel | None = None
    threats: list[Threat] = Field(default_factory=list)
    requirements: list[Requirement] = Field(default_factory=list)
    tests: list[SecurityTest] = Field(default_factory=list)
    validation: Validation = Field(default_factory=Validation)
    summary: str = ""
    stats: RunStats


class Analysis(AnalysisResult):
    """Veritabanina kaydedilmis analiz: sonuca kimlik, baslik ve olusturulma tarihi eklenir."""

    id: int
    title: str
    created_at: datetime


class AnalysisListItem(BaseModel):
    """Gecmis listesindeki kisa kayit (agir alanlar yok)."""

    id: int
    title: str
    status: AnalysisStatus
    created_at: datetime


class AnalysisRequest(BaseModel):
    """POST /api/analyses isteginin govdesi. Metin 5-8000 karakter olmali, degilse FastAPI 422 doner."""

    description: str = Field(min_length=5, max_length=8000)
