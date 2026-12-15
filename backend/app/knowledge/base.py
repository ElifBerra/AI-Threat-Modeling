"""Bilgi tabanı: resmî CWE ve OWASP ASVS listelerini okuyup sorgulayan sınıf.

Modelin yazdığı her CWE ve ASVS numarası bu listelerde aranır; olmayanlar sonuçtan çıkarılır.
Böylece modelin uydurduğu referanslar rapora girmez. CSV dosyaları backend/knowledge_base/
klasöründedir ve scripts/fetch_knowledge_base.py ile indirilir.
"""

import csv
import re
from dataclasses import dataclass
from pathlib import Path

CWE_FILE = "cwe.csv"
ASVS_FILE = "asvs.csv"

# Geçerli ASVS madde numarası: "bölüm.altbölüm.madde" (ör. 8.2.2).
_ASVS_ID = re.compile(r"^\d+\.\d+\.\d+$")


@dataclass(frozen=True)
class CweEntry:
    """Bir CWE kaydı: numara (CWE-639) ve resmî adı. frozen=True: oluşturulduktan sonra değiştirilemez."""

    id: str
    name: str


@dataclass(frozen=True)
class AsvsEntry:
    """Bir ASVS maddesi: numara, resmî metin, seviye (1-3) ve ait olduğu bölüm bilgileri."""

    id: str
    text: str
    level: str
    chapter: str
    section_id: str
    section: str


def _pick(row: dict, *names: str) -> str:
    """CSV satırından, verilen olası sütun adlarından ilk dolu olanın değerini alır.
    Resmî dosyaların sütun adları sürümler arasında değişebildiği için birden fazla ad denenir."""
    # Sütun adlarını küçük harfe ve boşluksuza çevir ki "CWE-ID" ile "cwe-id" aynı sayılsın.
    lowered = {k.strip().lower(): v for k, v in row.items() if k}
    for name in names:
        value = lowered.get(name)
        if value:
            return value.strip()
    return ""


def normalize_asvs_id(value: str) -> str:
    """ASVS numarasını tek biçime getirir: " V1.2.5 " -> "1.2.5", "v5.0.0-1.2.5" -> "1.2.5"."""
    text = value.strip()
    # Başındaki sürüm önekini ("v5.0.0-") at.
    text = re.sub(r"^v?\d+\.\d+\.\d+-", "", text, flags=re.IGNORECASE)
    # Başındaki "V" harfini at.
    return text.lstrip("vV")


class KnowledgeBase:
    def __init__(self, cwe: dict[str, CweEntry], asvs: dict[str, AsvsEntry]):
        self.cwe = cwe  # "CWE-639" -> CweEntry
        self.asvs = asvs  # "8.2.2" -> AsvsEntry

    @classmethod
    def load(cls, directory: Path) -> "KnowledgeBase":
        """Klasördeki iki CSV dosyasını okuyarak bilgi tabanı oluşturur."""
        return cls(cls._load_cwe(directory / CWE_FILE), cls._load_asvs(directory / ASVS_FILE))

    @staticmethod
    def _load_cwe(path: Path) -> dict[str, CweEntry]:
        if not path.exists():
            return {}  # dosya yoksa boş liste; `ready` yanlış olur ve API 503 döner
        entries = {}
        # utf-8-sig: Excel kaynaklı dosyaların başındaki gizli BOM karakterini yok sayar.
        with path.open(encoding="utf-8-sig", newline="") as handle:
            for row in csv.DictReader(handle):
                raw = _pick(row, "cwe-id", "cwe_id", "id")
                name = _pick(row, "name")
                # Resmî dosyada numara "639", bazen "CWE-639" yazılır; sayı kısmını al.
                number = raw.upper().removeprefix("CWE-")
                if number.isdigit() and name:
                    entries[f"CWE-{number}"] = CweEntry(f"CWE-{number}", name)
        return entries

    @staticmethod
    def _load_asvs(path: Path) -> dict[str, AsvsEntry]:
        if not path.exists():
            return {}
        entries = {}
        with path.open(encoding="utf-8-sig", newline="") as handle:
            for row in csv.DictReader(handle):
                req_id = normalize_asvs_id(_pick(row, "req_id", "requirement_id", "id", "#"))
                text = _pick(row, "req_description", "description", "requirement")
                # Başlık satırları veya bozuk kayıtlar (geçerli numarası/metni olmayan) atlanır.
                if not _ASVS_ID.match(req_id) or not text:
                    continue
                # Bölüm kimliği yoksa maddenin numarasından türet: "8.2.2" -> "8.2".
                section_id = normalize_asvs_id(_pick(row, "section_id")) or req_id.rsplit(".", 1)[0]
                entries[req_id] = AsvsEntry(
                    id=req_id,
                    text=text,
                    level=_pick(row, "l", "level"),
                    chapter=_pick(row, "chapter_name", "chapter"),
                    section_id=section_id,
                    section=_pick(row, "section_name", "section"),
                )
        return entries

    @property
    def ready(self) -> bool:
        """İki liste de dolu mu? Değilse sistem analiz yapamaz (CSV'ler indirilmemiştir)."""
        return bool(self.cwe) and bool(self.asvs)

    def has_cwe(self, cwe_id: str) -> bool:
        """Bu CWE numarası resmî listede var mı? (ör. "CWE-639")"""
        return cwe_id in self.cwe

    def find_asvs(self, value: str) -> AsvsEntry | None:
        """ASVS maddesini bulur (yazım biçimi önemsiz: "V8.2.2", "8.2.2" aynıdır). Yoksa None."""
        return self.asvs.get(normalize_asvs_id(value))

    def asvs_sections(self) -> list[tuple[str, str, str]]:
        """Tüm ASVS bölümlerini (bölüm kimliği, bölüm adı, alt bölüm adı) olarak, sayısal sırada verir.
        Gereksinim isteminde modele "şu bölümlerden seç" listesi olarak gösterilir."""
        seen: dict[str, tuple[str, str, str]] = {}
        for entry in self.asvs.values():
            # setdefault: her bölümü yalnızca bir kez ekle.
            seen.setdefault(entry.section_id, (entry.section_id, entry.chapter, entry.section))
        # "10.1" ile "2.1" doğru sıralansın diye metin yerine sayı listesine göre sırala.
        return sorted(seen.values(), key=lambda item: [int(p) for p in item[0].split(".")])

    def asvs_in_section(self, section_id: str) -> list[AsvsEntry]:
        """Bir bölümdeki tüm maddeler. Model yanlış numara yazdığında doğru seçenekleri göstermek için."""
        return [e for e in self.asvs.values() if e.section_id == section_id]
