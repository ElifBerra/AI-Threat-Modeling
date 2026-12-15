"""Analizlerin SQLite veritabanında saklanması.

Tek bir tablo vardır (`analyses`). Analizin tamamı (sistem modeli, tehditler, gereksinimler,
testler...) JSON metni olarak `data` sütununda tutulur. Böylece analiz şeması değişse bile
tablo yapısı değişmez; listeleme için gereken alanlar (başlık, durum, tarih) ayrı sütunlardır.
"""

import json
import re
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

from app.schemas import Analysis, AnalysisListItem, AnalysisResult

# Tablo yoksa oluşturur (IF NOT EXISTS: varsa dokunmaz).
SCHEMA = """
CREATE TABLE IF NOT EXISTS analyses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    data TEXT NOT NULL
)
"""

# Geçmiş listesinde gösterilecek başlığın en fazla uzunluğu (karakter).
TITLE_LENGTH = 70


def make_title(description: str) -> str:
    """Açıklamanın ilk cümlesini başlık yapar; uzunsa kelime sınırında keser."""
    # Boş olmayan ilk satırı al; hiç yoksa "Analiz" yaz.
    first_line = next((line.strip() for line in description.splitlines() if line.strip()), "Analiz")
    # Satırdaki ilk cümleyi bul (. ! veya ? ile biten kısım). Bulamazsa tüm satırı kullan.
    match = re.match(r"(.+?[.!?])(\s|$)", first_line)
    # Sondaki noktalama işaretlerini at: "Bir uygulama." -> "Bir uygulama"
    sentence = (match.group(1) if match else first_line).rstrip(".!?").strip() or first_line
    if len(sentence) <= TITLE_LENGTH:
        return sentence
    # Çok uzunsa son kelimeyi ortasından kesmemek için son boşlukta kes ve "…" ekle.
    cut = sentence[: TITLE_LENGTH - 1]
    return cut[: cut.rfind(" ")].rstrip(" ,;:") + "…" if " " in cut else cut + "…"


class AnalysisStore:
    """Analizleri kaydeden, okuyan, listeleyen ve silen sınıf."""

    def __init__(self, path: str):
        self.path = path
        # data/ klasörü yoksa oluştur.
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        # Uygulama ilk açıldığında tabloyu hazırla.
        with self._connect() as connection:
            connection.execute(SCHEMA)

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        """Her işlem için yeni bağlantı açar; işlem başarılıysa kaydeder (commit), sonunda her halükârda kapatır."""
        connection = sqlite3.connect(self.path)
        try:
            yield connection
            connection.commit()
        finally:
            connection.close()

    def save(self, result: AnalysisResult) -> Analysis:
        """Pipeline sonucunu veritabanına yazar ve kimlik/başlık/tarih eklenmiş halini döndürür."""
        title = make_title(result.description)
        created_at = datetime.now(timezone.utc)
        with self._connect() as connection:
            # "?" yer tutucuları SQL injection'ı önler: değerler SQL metnine birleştirilmez, ayrıca gönderilir.
            cursor = connection.execute(
                "INSERT INTO analyses (title, status, created_at, data) VALUES (?, ?, ?, ?)",
                (title, result.status.value, created_at.isoformat(), result.model_dump_json()),
            )
            analysis_id = cursor.lastrowid  # SQLite'ın verdiği yeni kayıt numarası
        return Analysis(**result.model_dump(), id=analysis_id, title=title, created_at=created_at)

    def get(self, analysis_id: int) -> Analysis | None:
        """Kimliği verilen analizi döndürür; yoksa None."""
        with self._connect() as connection:
            row = connection.execute(
                "SELECT id, title, created_at, data FROM analyses WHERE id = ?", (analysis_id,)
            ).fetchone()
        if row is None:
            return None
        # row[3] JSON metnidir; sözlüğe çevirip Analysis şemasına göre yeniden doğrularız.
        return Analysis(**json.loads(row[3]), id=row[0], title=row[1], created_at=row[2])

    def list(self) -> list[AnalysisListItem]:
        """Geçmiş listesi için yalnızca özet alanları (ağır `data` sütunu okunmaz), en yeni en üstte."""
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT id, title, status, created_at FROM analyses ORDER BY id DESC"
            ).fetchall()
        return [AnalysisListItem(id=r[0], title=r[1], status=r[2], created_at=r[3]) for r in rows]

    def delete(self, analysis_id: int) -> bool:
        """Analizi siler. Gerçekten bir kayıt silindiyse True, öyle bir kayıt yoksa False döner."""
        with self._connect() as connection:
            cursor = connection.execute("DELETE FROM analyses WHERE id = ?", (analysis_id,))
            deleted = cursor.rowcount > 0
        return deleted
