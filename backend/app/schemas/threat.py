"""Tehdit semalari ve risk hesabi.

Iki asamali yapi: model yalnizca `ThreatDraft` (taslak) uretir. Kimlik (T-01) ve risk seviyesi
modele birakilmaz; kod bunlari ekleyerek `Threat` (son hal) nesnesini olusturur.
"""

import re
from enum import Enum

from pydantic import BaseModel, Field, field_validator


class Stride(str, Enum):
    """STRIDE'in alti tehdit kategorisi (deger = tek harflik kisaltma)."""

    SPOOFING = "S"  # kimlik sahteciligi
    TAMPERING = "T"  # kurcalama
    REPUDIATION = "R"  # inkar
    INFORMATION_DISCLOSURE = "I"  # bilgi ifsasi
    DENIAL_OF_SERVICE = "D"  # hizmet engelleme
    ELEVATION_OF_PRIVILEGE = "E"  # yetki yukseltme


# Kategorilerin raporlarda ve istemlerde gorunen Turkce (Ingilizce) adlari.
STRIDE_LABELS = {
    Stride.SPOOFING: "Kimlik sahteciliği (Spoofing)",
    Stride.TAMPERING: "Kurcalama (Tampering)",
    Stride.REPUDIATION: "İnkâr (Repudiation)",
    Stride.INFORMATION_DISCLOSURE: "Bilgi ifşası (Information Disclosure)",
    Stride.DENIAL_OF_SERVICE: "Hizmet engelleme (Denial of Service)",
    Stride.ELEVATION_OF_PRIVILEGE: "Yetki yükseltme (Elevation of Privilege)",
}


class Level(str, Enum):
    """Olasilik ve etki icin uc seviyeli olcek (modelin verdigi degerler)."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class RiskLevel(str, Enum):
    """Hesaplanan risk seviyesi (olasilik ve etkiden turetilir)."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


# Seviyeleri sayiya cevirir: dusuk=1, orta=2, yuksek=3.
_LEVEL_SCORE = {Level.LOW: 1, Level.MEDIUM: 2, Level.HIGH: 3}
# Gecerli CWE bicimi: "CWE-" ve ardindan yalnizca rakamlar.
_CWE_PATTERN = re.compile(r"^CWE-\d+$")


def risk_from(likelihood: Level, impact: Level) -> RiskLevel:
    """Risk matrisi: olasilik ve etki puanlari toplanir.
    6 (yuksek+yuksek) kritik, 5 yuksek, 4 orta, 3 ve alti dusuk. Ayni girdi her zaman ayni riski verir."""
    score = _LEVEL_SCORE[likelihood] + _LEVEL_SCORE[impact]
    if score == 6:
        return RiskLevel.CRITICAL
    if score == 5:
        return RiskLevel.HIGH
    if score == 4:
        return RiskLevel.MEDIUM
    return RiskLevel.LOW


class ThreatDraft(BaseModel):
    """Modelin yazdigi taslak tehdit (kimlik ve risk henuz yok)."""

    component_id: str  # tehdidin bagli oldugu bilesen (C-xx)
    stride: list[Stride] = Field(min_length=1)  # bir tehdit birden fazla kategoriye girebilir
    title: str = Field(min_length=1)
    description: str = Field(min_length=1)
    cwe_ids: list[str] = Field(default_factory=list)  # ilgili zafiyet turleri (resmi listeyle sonradan dogrulanir)
    likelihood: Level  # gerceklesme olasiligi
    impact: Level  # gerceklesirse etkisi

    @field_validator("cwe_ids", mode="before")
    @classmethod
    def normalize_cwe(cls, values: list) -> list[str]:
        """CWE numaralarini tek bicime getirir. mode="before": alan dogrulanmadan once calisir."""
        result = []
        for value in values or []:
            text = str(value).strip().upper()
            # Model yalnizca "639" yazmis olabilir; basina "CWE-" ekle.
            if text.isdigit():
                text = f"CWE-{text}"
            # "CWE-abc", "XSS" gibi bozuk bicimleri reddet (model bu hatayla uyarilip duzeltir).
            if not _CWE_PATTERN.match(text):
                raise ValueError(f"Geçersiz CWE biçimi: {value}")
            # Ayni numarayi iki kez ekleme.
            if text not in result:
                result.append(text)
        return result


class NotApplicable(BaseModel):
    """Modelin "bu bilesen/kategori cifti icin tehdit yok" dedigi ve gerekcesini yazdigi kayit."""

    component_id: str
    stride: Stride
    reason: str = Field(min_length=1)


class ThreatGeneration(BaseModel):
    """Tehdit asamasinda modelin dondurdugu JSON'un kabi."""

    threats: list[ThreatDraft] = Field(default_factory=list)
    not_applicable: list[NotApplicable] = Field(default_factory=list)


class Threat(ThreatDraft):
    """Son hal: taslaga kod tarafindan verilen kimlik ve hesaplanan risk eklenmistir."""

    id: str = Field(pattern=r"^T-\d{2,}$")
    risk: RiskLevel
