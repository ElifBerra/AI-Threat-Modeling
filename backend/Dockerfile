# Backend (FastAPI) için Docker imajı.

# Başlangıç imajı: küçük (slim) bir Python 3.12.
FROM python:3.12-slim

# Konteyner içindeki çalışma klasörü; sonraki komutlar buradan çalışır.
WORKDIR /app

# PDF raporundaki Türkçe karakterler için DejaVu yazı tiplerini kur (config.pdf_font_dir bu yola bakar).
# --no-install-recommends gereksiz paketleri kurmaz; son satır, imajı küçültmek için paket önbelleğini siler.
RUN apt-get update \
    && apt-get install -y --no-install-recommends fonts-dejavu-core \
    && rm -rf /var/lib/apt/lists/*

# Önce yalnızca bağımlılık listesini kopyala ve kur. Kod değişse bile bu katman önbellekten gelir,
# böylece her derlemede paketler yeniden indirilmez.
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Sonra uygulamanın geri kalanını (kod, knowledge_base, vb.) kopyala. (.dockerignore'dakiler hariç)
COPY . .

# Uygulamanın 8000 portunu kullandığını belgeler (portu dışarı açan docker-compose.yml'dir).
EXPOSE 8000

# Konteyner başlayınca çalışacak komut: uvicorn sunucusu app/main.py içindeki "app" nesnesini yayınlar.
# 0.0.0.0: konteyner dışından gelen bağlantıları da kabul et.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
