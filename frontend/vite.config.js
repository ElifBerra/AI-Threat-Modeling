// Vite (arayuz gelistirme sunucusu) ayari.
import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    // Gelistirme sirasinda arayuz 5173'te calisir; "/api" ile baslayan istekleri backend'e (varsayilan 8000) iletir.
    // Boylece tarayici tek adresle konusur ve CORS sorunu yasanmaz.
    proxy: {
      '/api': {
        target: process.env.API_TARGET || 'http://localhost:8000',
        changeOrigin: true,
        // Analiz uzun surebildigi icin bekleme siniri 5 dakika.
        timeout: 300000,
        proxyTimeout: 300000,
      },
    },
  },
})
