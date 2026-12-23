"""Bilgi tabani: resmi CWE ve OWASP ASVS listelerini okuyup sorgulayan sinif.

Modelin yazdigi her CWE ve ASVS numarasi bu listelerde aranir; olmayanlar sonuctan cikarilir.
Boylece modelin uydurdugu referanslar rapora girmez. CSV dosyalari backend/knowledge_base/
klasorundedir ve scripts/fetch_knowledge_base.py ile indirilir.
"""

import csv
import re
from dataclasses import dataclass
from pathlib import Path

CWE_FILE = "cwe.csv"
ASVS_FILE = "asvs.csv"

# Gecerli ASVS madde numarasi: "bolum.altbolum.madde" (or. 8.2.2).
_ASVS_ID = re.compile(r"^\d+\.\d+\.\d+$")


@dataclass(frozen=True)
class CweEntry:
    """Bir CWE kaydi: numara (CWE-639) ve resmi adi. frozen=True: olusturulduktan sonra degistirilemez."""

    id: str
    name: str


@dataclass(frozen=True)
class AsvsEntry:
    """Bir ASVS maddesi: numara, resmi metin, seviye (1-3) ve ait oldugu bolum bilgileri."""

    id: str
    text: str
    level: str
    chapter: str
    section_id: str
    section: str


def _pick(row: dict, *names: str) -> str:
    """CSV satirindan, verilen olasi sutun adlarindan ilk dolu olanin degerini alir.
    Resmi dosyalarin sutun adlari surumler arasinda degisebildigi icin birden fazla ad denenir."""
    # Sutun adlarini kucuk harfe ve bosluksuza cevir ki "CWE-ID" ile "cwe-id" ayni sayilsin.
    lowered = {k.strip().lower(): v for k, v in row.items() if k}
    for name in names:
        value = lowered.get(name)
        if value:
            return value.strip()
    return ""


def normalize_asvs_id(value: str) -> str:
    """ASVS numarasini tek bicime getirir: " V1.2.5 " -> "1.2.5", "v5.0.0-1.2.5" -> "1.2.5"."""
    text = value.strip()
    # Basindaki surum onekini ("v5.0.0-") at.
    text = re.sub(r"^v?\d+\.\d+\.\d+-", "", text, flags=re.IGNORECASE)
    # Basindaki "V" harfini at.
    return text.lstrip("vV")


class KnowledgeBase:
    def __init__(self, cwe: dict[str, CweEntry], asvs: dict[str, AsvsEntry]):
        self.cwe = cwe  # "CWE-639" -> CweEntry
        self.asvs = asvs  # "8.2.2" -> AsvsEntry

    @classmethod
    def load(cls, directory: Path) -> "KnowledgeBase":
        """Klasordeki iki CSV dosyasini okuyarak bilgi tabani olusturur."""
        return cls(cls._load_cwe(directory / CWE_FILE), cls._load_asvs(directory / ASVS_FILE))

    @staticmethod
    def _load_cwe(path: Path) -> dict[str, CweEntry]:
        if not path.exists():
            return {}  # dosya yoksa bos liste; `ready` yanlis olur ve API 503 doner
        entries = {}
        # utf-8-sig: Excel kaynakli dosyalarin basindaki gizli BOM karakterini yok sayar.
        with path.open(encoding="utf-8-sig", newline="") as handle:
            for row in csv.DictReader(handle):
                raw = _pick(row, "cwe-id", "cwe_id", "id")
                name = _pick(row, "name")
                # Resmi dosyada numara "639", bazen "CWE-639" yazilir; sayi kismini al.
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
                # Baslik satirlari veya bozuk kayitlar (gecerli numarasi/metni olmayan) atlanir.
                if not _ASVS_ID.match(req_id) or not text:
                    continue
                # Bolum kimligi yoksa maddenin numarasindan turet: "8.2.2" -> "8.2".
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
        """Iki liste de dolu mu? Degilse sistem analiz yapamaz (CSV'ler indirilmemistir)."""
        return bool(self.cwe) and bool(self.asvs)

    def has_cwe(self, cwe_id: str) -> bool:
        """Bu CWE numarasi resmi listede var mi? (or. "CWE-639")"""
        return cwe_id in self.cwe

    def find_asvs(self, value: str) -> AsvsEntry | None:
        """ASVS maddesini bulur (yazim bicimi onemsiz: "V8.2.2", "8.2.2" aynidir). Yoksa None."""
        return self.asvs.get(normalize_asvs_id(value))

    def asvs_sections(self) -> list[tuple[str, str, str]]:
        """Tum ASVS bolumlerini (bolum kimligi, bolum adi, alt bolum adi) olarak, sayisal sirada verir.
        Gereksinim isteminde modele "su bolumlerden sec" listesi olarak gosterilir."""
        seen: dict[str, tuple[str, str, str]] = {}
        for entry in self.asvs.values():
            # setdefault: her bolumu yalnizca bir kez ekle.
            seen.setdefault(entry.section_id, (entry.section_id, entry.chapter, entry.section))
        # "10.1" ile "2.1" dogru siralansin diye metin yerine sayi listesine gore sirala.
        return sorted(seen.values(), key=lambda item: [int(p) for p in item[0].split(".")])

    def asvs_in_section(self, section_id: str) -> list[AsvsEntry]:
        """Bir bolumdeki tum maddeler. Model yanlis numara yazdiginda dogru secenekleri gostermek icin."""
        return [e for e in self.asvs.values() if e.section_id == section_id]
