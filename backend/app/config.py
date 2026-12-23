"""Uygulama ayarlari.

Ayarlar iki yerden okunur: proje kokundeki `.env` dosyasindan ve isletim sistemi ortam
degiskenlerinden. Ayni ayar hem `.env`'de hem ortam degiskeninde varsa ortam degiskeni kazanir.
Kod icinde bir ayara `settings.model_name` gibi erisilir; hicbir yerde sabit (hard-coded) deger yoktur.
"""

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

# Proje kok klasoru: bu dosya backend/app/config.py oldugu icin iki ust klasor (parents[2]) kok olur.
# Boylece uvicorn backend/ icinden baslatilsa bile kokteki .env dosyasi bulunur.
_ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    # env_file: okunacak .env dosyalari (once kokteki, yoksa calisilan klasordeki).
    # extra="ignore": .env icinde burada tanimli olmayan degiskenler olsa bile hata verme.
    model_config = SettingsConfigDict(env_file=(_ROOT / ".env", ".env"), extra="ignore")

    # Claude API anahtari. .env icinde ANTHROPIC_API_KEY=... olarak yazilir. Bossa gercek model calismaz.
    anthropic_api_key: str = ""
    # true ise gercek model yerine hazir ornek verilerle calisan DemoClient kullanilir (anahtar gerekmez).
    demo_mode: bool = False
    # Kullanilacak Claude modeli. Haiku 5.5, ders projesi icin en ucuz secenek.
    model_name: str = "claude-haiku-5-5"
    # Tek bir model cagrisinda uretilebilecek en fazla cikti token'i (uzunluk siniri).
    max_tokens: int = 12000
    # Ayni anda en fazla kac model cagrisi yapilabilir (buyuk sistemlerde parcalar paralel calisir).
    max_parallel: int = 8
    # Model gecersiz/kurallara aykiri cikti verirse ayni asama icin en fazla kac kez yeniden sorulur.
    max_retries: int = 2
    # SQLite veritabani dosyasinin yolu (klasoru yoksa storage.py olusturur).
    database_path: str = "data/app.db"
    # CWE ve ASVS CSV dosyalarinin bulundugu klasor (backend/ klasorune gore).
    knowledge_base_dir: str = "knowledge_base"
    # PDF raporunda Turkce karakterleri gostermek icin gereken DejaVu yazi tiplerinin klasoru
    # (Docker imajinda fonts-dejavu-core paketiyle bu yola kurulur).
    pdf_font_dir: str = "/usr/share/fonts/truetype/dejavu"
    # API'ye tarayicidan istek atmasina izin verilen arayuz adresleri (CORS):
    # 5173 = Vite gelistirme sunucusu, 8080 = Docker'daki nginx.
    cors_origins: list[str] = ["http://localhost:5173", "http://localhost:8080"]


@lru_cache
def get_settings() -> Settings:
    # lru_cache sayesinde Settings yalnizca ilk cagrida olusturulur (.env bir kez okunur).
    # Bu yuzden .env degistirildiginde backend'in yeniden baslatilmasi gerekir.
    return Settings()
