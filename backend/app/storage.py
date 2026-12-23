"""Analizlerin SQLite veritabaninda saklanmasi.

Tek bir tablo vardir (`analyses`). Analizin tamami (sistem modeli, tehditler, gereksinimler,
testler...) JSON metni olarak `data` sutununda tutulur. Boylece analiz semasi degisse bile
tablo yapisi degismez; listeleme icin gereken alanlar (baslik, durum, tarih) ayri sutunlardir.
"""

import json
import re
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

from app.schemas import Analysis, AnalysisListItem, AnalysisResult

# Tablo yoksa olusturur (IF NOT EXISTS: varsa dokunmaz).
SCHEMA = """
CREATE TABLE IF NOT EXISTS analyses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    data TEXT NOT NULL
)
"""

# Gecmis listesinde gosterilecek basligin en fazla uzunlugu (karakter).
TITLE_LENGTH = 70


def make_title(description: str) -> str:
    """Aciklamanin ilk cumlesini baslik yapar; uzunsa kelime sinirinda keser."""
    # Bos olmayan ilk satiri al; hic yoksa "Analiz" yaz.
    first_line = next((line.strip() for line in description.splitlines() if line.strip()), "Analiz")
    # Satirdaki ilk cumleyi bul (. ! veya ? ile biten kisim). Bulamazsa tum satiri kullan.
    match = re.match(r"(.+?[.!?])(\s|$)", first_line)
    # Sondaki noktalama isaretlerini at: "Bir uygulama." -> "Bir uygulama"
    sentence = (match.group(1) if match else first_line).rstrip(".!?").strip() or first_line
    if len(sentence) <= TITLE_LENGTH:
        return sentence
    # Cok uzunsa son kelimeyi ortasindan kesmemek icin son boslukta kes ve "..." ekle.
    cut = sentence[: TITLE_LENGTH - 1]
    return cut[: cut.rfind(" ")].rstrip(" ,;:") + "…" if " " in cut else cut + "…"


class AnalysisStore:
    """Analizleri kaydeden, okuyan, listeleyen ve silen sinif."""

    def __init__(self, path: str):
        self.path = path
        # data/ klasoru yoksa olustur.
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        # Uygulama ilk acildiginda tabloyu hazirla.
        with self._connect() as connection:
            connection.execute(SCHEMA)

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        """Her islem icin yeni baglanti acar; islem basariliysa kaydeder (commit), sonunda her halukarda kapatir."""
        connection = sqlite3.connect(self.path)
        try:
            yield connection
            connection.commit()
        finally:
            connection.close()

    def save(self, result: AnalysisResult) -> Analysis:
        """Pipeline sonucunu veritabanina yazar ve kimlik/baslik/tarih eklenmis halini dondurur."""
        title = make_title(result.description)
        created_at = datetime.now(timezone.utc)
        with self._connect() as connection:
            # "?" yer tutuculari SQL injection'i onler: degerler SQL metnine birlestirilmez, ayrica gonderilir.
            cursor = connection.execute(
                "INSERT INTO analyses (title, status, created_at, data) VALUES (?, ?, ?, ?)",
                (title, result.status.value, created_at.isoformat(), result.model_dump_json()),
            )
            analysis_id = cursor.lastrowid  # SQLite'in verdigi yeni kayit numarasi
        return Analysis(**result.model_dump(), id=analysis_id, title=title, created_at=created_at)

    def get(self, analysis_id: int) -> Analysis | None:
        """Kimligi verilen analizi dondurur; yoksa None."""
        with self._connect() as connection:
            row = connection.execute(
                "SELECT id, title, created_at, data FROM analyses WHERE id = ?", (analysis_id,)
            ).fetchone()
        if row is None:
            return None
        # row[3] JSON metnidir; sozluge cevirip Analysis semasina gore yeniden dogrulariz.
        return Analysis(**json.loads(row[3]), id=row[0], title=row[1], created_at=row[2])

    def list(self) -> list[AnalysisListItem]:
        """Gecmis listesi icin yalnizca ozet alanlari (agir `data` sutunu okunmaz), en yeni en ustte."""
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT id, title, status, created_at FROM analyses ORDER BY id DESC"
            ).fetchall()
        return [AnalysisListItem(id=r[0], title=r[1], status=r[2], created_at=r[3]) for r in rows]

    def delete(self, analysis_id: int) -> bool:
        """Analizi siler. Gercekten bir kayit silindiyse True, oyle bir kayit yoksa False doner."""
        with self._connect() as connection:
            cursor = connection.execute("DELETE FROM analyses WHERE id = ?", (analysis_id,))
            deleted = cursor.rowcount > 0
        return deleted
