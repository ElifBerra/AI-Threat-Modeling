# Frontend (React + Vite) icin iki asamali (multi-stage) Docker imaji.

# --- Asama 1: derleme. Node ile arayuzu derleyip statik dosyalara (dist/) cevirir. ---
FROM node:22-alpine AS build

WORKDIR /app
# Once bagimlilik dosyalari: kod degisince paketler yeniden kurulmasin (katman onbellegi).
COPY package*.json ./
RUN npm install
# Sonra kaynak kodu kopyala ve derle.
COPY . .
RUN npm run build

# --- Asama 2: yayin. Yalnizca derlenmis dosyalari kucuk bir nginx imajina koyar; Node son imaja girmez. ---
FROM nginx:1.27-alpine

# nginx ayari: /api isteklerini backend'e yonlendirir, diger her sey icin index.html doner.
COPY nginx.conf /etc/nginx/conf.d/default.conf
# 1. asamada derlenen dosyalari nginx'in yayin klasorune al.
COPY --from=build /app/dist /usr/share/nginx/html

# nginx 80 portunu dinler (docker-compose bunu bilgisayarin 8080 portuna baglar).
EXPOSE 80
