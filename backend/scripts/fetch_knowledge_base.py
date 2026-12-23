"""Resmi CWE ve OWASP ASVS 5.0 listelerini internetten indirip knowledge_base/ klasorune yazar.

Calistirma (backend/ klasorunden):  python scripts/fetch_knowledge_base.py
Indirme sonrasi dosyalar okunur ve kayit sayilari yazdirilir; okunamiyorsa hata koduyla cikilir.
"""

import argparse
import io
import sys
import urllib.request
import zipfile
from pathlib import Path

# backend/ klasorunu arama yoluna ekle ki "app" paketi bulunabilsin.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.knowledge.base import ASVS_FILE, CWE_FILE, KnowledgeBase  # noqa: E402

# MITRE'nin "Research Concepts" (CWE-1000) gorunumu; zip icinde bir CSV dosyasi var.
CWE_URL = "https://cwe.mitre.org/data/csv/1000.csv.zip"
# OWASP ASVS 5.0.0 Ingilizce CSV dosyasi (GitHub'daki v5.0.0 etiketinden).
ASVS_URL = (
    "https://github.com/OWASP/ASVS/raw/v5.0.0/5.0/docs_en/"
    "OWASP_Application_Security_Verification_Standard_5.0.0_en.csv"
)


def download(url: str) -> bytes:
    """Adresi indirir ve ham baytlari dondurur (60 sn zaman asimi)."""
    request = urllib.request.Request(url, headers={"User-Agent": "ai-threat-modeling"})
    with urllib.request.urlopen(request, timeout=60) as response:
        return response.read()


def fetch_cwe(target: Path) -> None:
    """CWE zip dosyasini indirir, icindeki CSV'yi cikarip hedef dosyaya yazar."""
    archive = zipfile.ZipFile(io.BytesIO(download(CWE_URL)))
    name = next(n for n in archive.namelist() if n.endswith(".csv"))
    target.write_bytes(archive.read(name))


def fetch_asvs(target: Path) -> None:
    """ASVS CSV dosyasini indirip hedef dosyaya yazar."""
    target.write_bytes(download(ASVS_URL))


def main() -> int:
    parser = argparse.ArgumentParser(description="Resmî CWE ve OWASP ASVS 5.0 listelerini indirir.")
    # --dir: dosyalarin yazilacagi klasor (varsayilan: backend/knowledge_base).
    parser.add_argument("--dir", default=str(Path(__file__).resolve().parents[1] / "knowledge_base"))
    args = parser.parse_args()

    directory = Path(args.dir)
    directory.mkdir(parents=True, exist_ok=True)

    print(f"CWE listesi indiriliyor: {CWE_URL}")
    fetch_cwe(directory / CWE_FILE)
    print(f"ASVS 5.0 listesi indiriliyor: {ASVS_URL}")
    fetch_asvs(directory / ASVS_FILE)

    # Indirilenleri uygulamanin kullandigi sinifla okuyup dogrula: sutun adlari degismisse burada anlasilir.
    kb = KnowledgeBase.load(directory)
    print(f"CWE kaydı: {len(kb.cwe)}, ASVS maddesi: {len(kb.asvs)}, ASVS bölümü: {len(kb.asvs_sections())}")
    if not kb.ready:
        print("Dosyalar indirildi ancak okunamadı. Sütun adlarını kontrol edin.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
