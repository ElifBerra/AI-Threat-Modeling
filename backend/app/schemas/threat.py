"""Tehdit şemaları ve risk hesabı.

İki aşamalı yapı: model yalnızca `ThreatDraft` (taslak) üretir. Kimlik (T-01) ve risk seviyesi
modele bırakılmaz; kod bunları ekleyerek `Threat` (son hal) nesnesini oluşturur.
"""

import re
from enum import Enum

from pydantic import BaseModel, Field, field_validator


class Stride(str, Enum):
    """STRIDE'ın altı tehdit kategorisi (değer = tek harflik kısaltma)."""

    SPOOFING = "S"  # kimlik sahteciliği
    TAMPERING = "T"  # kurcalama
    REPUDIATION = "R"  # inkâr
    INFORMATION_DISCLOSURE = "I"  # bilgi ifşası
    DENIAL_OF_SERVICE = "D"  # hizmet engelleme
    ELEVATION_OF_PRIVILEGE = "E"  # yetki yükseltme


# Kategorilerin raporlarda ve istemlerde görünen Türkçe (İngilizce) adları.
STRIDE_LABELS = {
    Stride.SPOOFING: "Kimlik sahteciliği (Spoofing)",
    Stride.TAMPERING: "Kurcalama (Tampering)",
    Stride.REPUDIATION: "İnkâr (Repudiation)",
    Stride.INFORMATION_DISCLOSURE: "Bilgi ifşası (Information Disclosure)",
    Stride.DENIAL_OF_SERVICE: "Hizmet engelleme (Denial of Service)",
    Stride.ELEVATION_OF_PRIVILEGE: "Yetki yükseltme (Elevation of Privilege)",
}


class Level(str, Enum):
    """Olasılık ve etki için üç seviyeli ölçek (modelin verdiği değerler)."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class RiskLevel(str, Enum):
    """Hesaplanan risk seviyesi (olasılık ve etkiden türetilir)."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


# Seviyeleri sayıya çevirir: düşük=1, orta=2, yüksek=3.
_LEVEL_SCORE = {Level.LOW: 1, Level.MEDIUM: 2, Level.HIGH: 3}
# Geçerli CWE biçimi: "CWE-" ve ardından yalnızca rakamlar.
_CWE_PATTERN = re.compile(r"^CWE-\d+$")


def risk_from(likelihood: Level, impact: Level) -> RiskLevel:
    """Risk matrisi: olasılık ve etki puanları toplanır.
    6 (yüksek+yüksek) kritik, 5 yüksek, 4 orta, 3 ve altı düşük. Aynı girdi her zaman aynı riski verir."""
    score = _LEVEL_SCORE[likelihood] + _LEVEL_SCORE[impact]
    if score == 6:
        return RiskLevel.CRITICAL
    if score == 5:
        return RiskLevel.HIGH
    if score == 4:
        return RiskLevel.MEDIUM
    return RiskLevel.LOW


class ThreatDraft(BaseModel):
    """Modelin yazdığı taslak tehdit (kimlik ve risk henüz yok)."""

    component_id: str  # tehdidin bağlı olduğu bileşen (C-xx)
    stride: list[Stride] = Field(min_length=1)  # bir tehdit birden fazla kategoriye girebilir
    title: str = Field(min_length=1)
    description: str = Field(min_length=1)
    cwe_ids: list[str] = Field(default_factory=list)  # ilgili zafiyet türleri (resmî listeyle sonradan doğrulanır)
    likelihood: Level  # gerçekleşme olasılığı
    impact: Level  # gerçekleşirse etkisi

    @field_validator("cwe_ids", mode="before")
    @classmethod
    def normalize_cwe(cls, values: list) -> list[str]:
        """CWE numaralarını tek biçime getirir. mode="before": alan doğrulanmadan önce çalışır."""
        result = []
        for value in values or []:
            text = str(value).strip().upper()
            # Model yalnızca "639" yazmış olabilir; başına "CWE-" ekle.
            if text.isdigit():
                text = f"CWE-{text}"
            # "CWE-abc", "XSS" gibi bozuk biçimleri reddet (model bu hatayla uyarılıp düzeltir).
            if not _CWE_PATTERN.match(text):
                raise ValueError(f"Geçersiz CWE biçimi: {value}")
            # Aynı numarayı iki kez ekleme.
            if text not in result:
                result.append(text)
        return result


class NotApplicable(BaseModel):
    """Modelin "bu bileşen/kategori çifti için tehdit yok" dediği ve gerekçesini yazdığı kayıt."""

    component_id: str
    stride: Stride
    reason: str = Field(min_length=1)


class ThreatGeneration(BaseModel):
    """Tehdit aşamasında modelin döndürdüğü JSON'un kabı."""

    threats: list[ThreatDraft] = Field(default_factory=list)
    not_applicable: list[NotApplicable] = Field(default_factory=list)


class Threat(ThreatDraft):
    """Son hal: taslağa kod tarafından verilen kimlik ve hesaplanan risk eklenmiştir."""

    id: str = Field(pattern=r"^T-\d{2,}$")
    risk: RiskLevel
