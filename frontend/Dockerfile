# Frontend (React + Vite) için iki aşamalı (multi-stage) Docker imajı.

# --- Aşama 1: derleme. Node ile arayüzü derleyip statik dosyalara (dist/) çevirir. ---
FROM node:22-alpine AS build

WORKDIR /app
# Önce bağımlılık dosyaları: kod değişince paketler yeniden kurulmasın (katman önbelleği).
COPY package*.json ./
RUN npm install
# Sonra kaynak kodu kopyala ve derle.
COPY . .
RUN npm run build

# --- Aşama 2: yayın. Yalnızca derlenmiş dosyaları küçük bir nginx imajına koyar; Node son imaja girmez. ---
FROM nginx:1.27-alpine

# nginx ayarı: /api isteklerini backend'e yönlendirir, diğer her şey için index.html döner.
COPY nginx.conf /etc/nginx/conf.d/default.conf
# 1. aşamada derlenen dosyaları nginx'in yayın klasörüne al.
COPY --from=build /app/dist /usr/share/nginx/html

# nginx 80 portunu dinler (docker-compose bunu bilgisayarın 8080 portuna bağlar).
EXPOSE 80
