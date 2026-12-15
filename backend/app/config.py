"""Uygulama ayarları.

Ayarlar iki yerden okunur: proje kökündeki `.env` dosyasından ve işletim sistemi ortam
değişkenlerinden. Aynı ayar hem `.env`'de hem ortam değişkeninde varsa ortam değişkeni kazanır.
Kod içinde bir ayara `settings.model_name` gibi erişilir; hiçbir yerde sabit (hard-coded) değer yoktur.
"""

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

# Proje kök klasörü: bu dosya backend/app/config.py olduğu için iki üst klasör (parents[2]) kök olur.
# Böylece uvicorn backend/ içinden başlatılsa bile kökteki .env dosyası bulunur.
_ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    # env_file: okunacak .env dosyaları (önce kökteki, yoksa çalışılan klasördeki).
    # extra="ignore": .env içinde burada tanımlı olmayan değişkenler olsa bile hata verme.
    model_config = SettingsConfigDict(env_file=(_ROOT / ".env", ".env"), extra="ignore")

    # Claude API anahtarı. .env içinde ANTHROPIC_API_KEY=... olarak yazılır. Boşsa gerçek model çalışmaz.
    anthropic_api_key: str = ""
    # true ise gerçek model yerine hazır örnek verilerle çalışan DemoClient kullanılır (anahtar gerekmez).
    demo_mode: bool = False
    # Kullanılacak Claude modeli. Haiku 5.5, ders projesi için en ucuz seçenek.
    model_name: str = "claude-haiku-5-5"
    # Tek bir model çağrısında üretilebilecek en fazla çıktı token'ı (uzunluk sınırı).
    max_tokens: int = 12000
    # Aynı anda en fazla kaç model çağrısı yapılabilir (büyük sistemlerde parçalar paralel çalışır).
    max_parallel: int = 8
    # Model geçersiz/kurallara aykırı çıktı verirse aynı aşama için en fazla kaç kez yeniden sorulur.
    max_retries: int = 2
    # SQLite veritabanı dosyasının yolu (klasörü yoksa storage.py oluşturur).
    database_path: str = "data/app.db"
    # CWE ve ASVS CSV dosyalarının bulunduğu klasör (backend/ klasörüne göre).
    knowledge_base_dir: str = "knowledge_base"
    # PDF raporunda Türkçe karakterleri göstermek için gereken DejaVu yazı tiplerinin klasörü
    # (Docker imajında fonts-dejavu-core paketiyle bu yola kurulur).
    pdf_font_dir: str = "/usr/share/fonts/truetype/dejavu"
    # API'ye tarayıcıdan istek atmasına izin verilen arayüz adresleri (CORS):
    # 5173 = Vite geliştirme sunucusu, 8080 = Docker'daki nginx.
    cors_origins: list[str] = ["http://localhost:5173", "http://localhost:8080"]


@lru_cache
def get_settings() -> Settings:
    # lru_cache sayesinde Settings yalnızca ilk çağrıda oluşturulur (.env bir kez okunur).
    # Bu yüzden .env değiştirildiğinde backend'in yeniden başlatılması gerekir.
    return Settings()
