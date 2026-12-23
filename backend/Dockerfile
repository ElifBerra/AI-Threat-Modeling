# Backend (FastAPI) icin Docker imaji.

# Baslangic imaji: kucuk (slim) bir Python 3.12.
FROM python:3.12-slim

# Konteyner icindeki calisma klasoru; sonraki komutlar buradan calisir.
WORKDIR /app

# PDF raporundaki Turkce karakterler icin DejaVu yazi tiplerini kur (config.pdf_font_dir bu yola bakar).
# --no-install-recommends gereksiz paketleri kurmaz; son satir, imaji kucultmek icin paket onbellegini siler.
RUN apt-get update \
    && apt-get install -y --no-install-recommends fonts-dejavu-core \
    && rm -rf /var/lib/apt/lists/*

# Once yalnizca bagimlilik listesini kopyala ve kur. Kod degisse bile bu katman onbellekten gelir,
# boylece her derlemede paketler yeniden indirilmez.
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Sonra uygulamanin geri kalanini (kod, knowledge_base, vb.) kopyala. (.dockerignore'dakiler haric)
COPY . .

# Uygulamanin 8000 portunu kullandigini belgeler (portu disari acan docker-compose.yml'dir).
EXPOSE 8000

# Konteyner baslayinca calisacak komut: uvicorn sunucusu app/main.py icindeki "app" nesnesini yayinlar.
# 0.0.0.0: konteyner disindan gelen baglantilari da kabul et.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
