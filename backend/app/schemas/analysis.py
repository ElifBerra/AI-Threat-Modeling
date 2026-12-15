"""Bir analizin tamamını ve yardımcı kayıt türlerini tanımlayan şemalar."""

from datetime import datetime
from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field

from app.schemas.requirement import Requirement
from app.schemas.security_test import SecurityTest
from app.schemas.system_model import SystemModel
from app.schemas.threat import NotApplicable, Stride, Threat


class AnalysisStatus(str, Enum):
    """Analizin sonuç durumu."""

    COMPLETED = "completed"  # tüm aşamalar bitti
    NEEDS_INFO = "needs_info"  # tanım yetersiz, kullanıcıya soru soruldu
    OFF_TOPIC = "off_topic"  # metin yazılım güvenliğiyle ilgisiz
    FAILED = "failed"  # bir aşama düzeltilemeyen hatayla durdu


class CoverageGap(BaseModel):
    """Kural tabanının zorunlu tuttuğu ama ne tehdit ne "uygulanamaz" gerekçesiyle karşılanmamış çift."""

    component_id: str
    stride: Stride


class RejectedReference(BaseModel):
    """Resmî listede bulunamadığı için sonuçtan çıkarılan CWE veya ASVS numarası (modelin uydurması)."""

    source_id: str  # numarayı yazan tehdit/gereksinim (T-xx veya G-xx)
    kind: Literal["cwe", "asvs"]
    value: str  # modelin yazdığı numara


# İzlenebilirlik kontrolünün bulabileceği sorun türleri.
TraceIssueKind = Literal[
    "broken_reference",  # var olmayan bir kimliğe bağlı kayıt
    "threat_without_requirement",  # gereksinimi olmayan tehdit
    "threat_without_test",  # testi olmayan tehdit
    "requirement_without_test",  # testi olmayan gereksinim
]


class TraceIssue(BaseModel):
    kind: TraceIssueKind
    ref: str  # sorunlu kaydın kimliği
    message: str  # kullanıcıya gösterilen açıklama


class Validation(BaseModel):
    """Kod tarafından yapılan tüm doğrulamaların sonuçları (rapordaki "Doğrulama" bölümü)."""

    coverage_gaps: list[CoverageGap] = Field(default_factory=list)
    not_applicable: list[NotApplicable] = Field(default_factory=list)
    rejected_references: list[RejectedReference] = Field(default_factory=list)
    trace_issues: list[TraceIssue] = Field(default_factory=list)


class RunStats(BaseModel):
    """Çalışma istatistikleri: süre, token tüketimi, model çağrı ve yeniden deneme sayısı."""

    model: str
    duration_seconds: float = 0.0
    input_tokens: int = 0
    output_tokens: int = 0
    calls: int = 0
    retries: int = 0


class AnalysisResult(BaseModel):
    """Pipeline'ın ürettiği sonuç (henüz veritabanı kimliği yok)."""

    status: AnalysisStatus
    description: str  # kullanıcının yazdığı sistem tanımı
    questions: list[str] = Field(default_factory=list)  # needs_info durumunda sorulan sorular
    message: str | None = None  # off_topic durumunda gösterilen sabit mesaj
    error: str | None = None  # failed durumunda hata metni
    failed_stage: str | None = None  # failed durumunda hangi aşamada durduğu
    system: SystemModel | None = None
    threats: list[Threat] = Field(default_factory=list)
    requirements: list[Requirement] = Field(default_factory=list)
    tests: list[SecurityTest] = Field(default_factory=list)
    validation: Validation = Field(default_factory=Validation)
    summary: str = ""
    stats: RunStats


class Analysis(AnalysisResult):
    """Veritabanına kaydedilmiş analiz: sonuca kimlik, başlık ve oluşturulma tarihi eklenir."""

    id: int
    title: str
    created_at: datetime


class AnalysisListItem(BaseModel):
    """Geçmiş listesindeki kısa kayıt (ağır alanlar yok)."""

    id: int
    title: str
    status: AnalysisStatus
    created_at: datetime


class AnalysisRequest(BaseModel):
    """POST /api/analyses isteğinin gövdesi. Metin 5-8000 karakter olmalı, değilse FastAPI 422 döner."""

    description: str = Field(min_length=5, max_length=8000)
