// Arayuz ile backend arasindaki tum HTTP istekleri bu dosyadan yapilir.
// Boylece adresler ve hata yonetimi tek yerde durur.
const BASE = '/api'

// Ortak istek fonksiyonu: istegi gonderir, hatalari kullanicinin anlayacagi mesaja cevirir.
async function request(path, options = {}) {
  let response
  try {
    response = await fetch(`${BASE}${path}`, {
      headers: { 'Content-Type': 'application/json' },
      ...options,
    })
  } catch {
    throw new Error('Sunucuya ulaşılamadı. Backend çalışıyor mu?')
  }
  // Sunucu hata kodu dondurduyse cevaptaki 'detail' alanini mesaj olarak kullan.
  if (!response.ok) {
    const body = await response.json().catch(() => null)
    const detail = body?.detail
    const message = typeof detail === 'string' ? detail : detail ? JSON.stringify(detail) : response.statusText
    throw new Error(message || 'İstek başarısız oldu')
  }
  // 204: basarili ama icerik yok (ornegin silme islemi).
  return response.status === 204 ? null : response.json()
}

// API uclari: durum kontrolu, listeleme, detay, silme, yeni analiz ve rapor indirme.
export const getHealth = () => request('/health')
export const listAnalyses = () => request('/analyses')
export const getAnalysis = (id) => request(`/analyses/${id}`)
export const deleteAnalysis = (id) => request(`/analyses/${id}`, { method: 'DELETE' })
export const createAnalysis = (description) =>
  request('/analyses', { method: 'POST', body: JSON.stringify({ description }) })
export const exportUrl = (id, format) => `${BASE}/analyses/${id}/export/${format}`
