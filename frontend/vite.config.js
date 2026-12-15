// Vite (arayüz geliştirme sunucusu) ayarı.
import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    // Geliştirme sırasında arayüz 5173'te çalışır; "/api" ile başlayan istekleri backend'e (varsayılan 8000) iletir.
    // Böylece tarayıcı tek adresle konuşur ve CORS sorunu yaşanmaz.
    proxy: {
      '/api': {
        target: process.env.API_TARGET || 'http://localhost:8000',
        changeOrigin: true,
        // Analiz uzun sürebildiği için bekleme sınırı 5 dakika.
        timeout: 300000,
        proxyTimeout: 300000,
      },
    },
  },
})
