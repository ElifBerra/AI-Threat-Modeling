// Ana bilesen: uygulamanin durumunu (state) tutar ve ekranin parcalarini bir araya getirir.
// Akis: kullanici sistemi anlatir -> backend analiz eder -> sonuc ekranda gosterilir.
import { useCallback, useEffect, useRef, useState } from 'react'
import { createAnalysis, deleteAnalysis, getAnalysis, getHealth, listAnalyses } from './api.js'
import Icon from './components/Icon.jsx'
import Sidebar from './components/Sidebar.jsx'
import Welcome from './components/Welcome.jsx'
import Composer from './components/Composer.jsx'
import Conversation from './components/Conversation.jsx'

export default function App() {
  // State degiskenleri:
  // analyses: gecmis analiz listesi, current: ekranda acik olan analiz,
  // pending: su an analiz edilen metin, draft: giris kutusundaki yazi,
  // answeringId: ek soru cevaplanan analiz, health: backend durumu,
  // drawerOpen: mobilde yan menu acik mi.
  const [analyses, setAnalyses] = useState([])
  const [current, setCurrent] = useState(null)
  const [pending, setPending] = useState(null)
  const [draft, setDraft] = useState('')
  const [answeringId, setAnsweringId] = useState(null)
  const [error, setError] = useState('')
  const [health, setHealth] = useState(null)
  const [drawerOpen, setDrawerOpen] = useState(false)
  const composerRef = useRef(null)
  const scrollRef = useRef(null)

  // Gecmis analiz listesini backend'den yeniden ceker.
  const refresh = useCallback(async () => {
    try {
      setAnalyses(await listAnalyses())
    } catch (e) {
      setError(e.message)
    }
  }, [])

  // Sayfa ilk acildiginda listeyi ve sunucu durumunu al.
  useEffect(() => {
    refresh()
    getHealth()
      .then(setHealth)
      .catch(() => setHealth(null))
  }, [refresh])

  // Baska bir analize gecince sayfayi en uste kaydir.
  useEffect(() => {
    scrollRef.current?.scrollTo({ top: 0 })
  }, [current?.id, pending])

  // Yazi kutusuna odaklanir.
  const focusComposer = () => setTimeout(() => composerRef.current?.focus(), 0)

  // 'Yeni analiz': ekrani temizler.
  const startNew = () => {
    setCurrent(null)
    setDraft('')
    setAnsweringId(null)
    setError('')
    setDrawerOpen(false)
    focusComposer()
  }

  // Gecmisten bir analizi acar.
  const open = async (id) => {
    setError('')
    setDrawerOpen(false)
    setAnsweringId(null)
    try {
      setCurrent(await getAnalysis(id))
    } catch (e) {
      setError(e.message)
    }
  }

  // Onay aldiktan sonra analizi siler.
  const remove = async (id) => {
    if (!window.confirm('Bu analiz kalıcı olarak silinsin mi?')) return
    try {
      await deleteAnalysis(id)
      if (current?.id === id) startNew()
      refresh()
    } catch (e) {
      setError(e.message)
    }
  }

  // Tanimi backend'e gonderip yeni analiz olusturur.
  // Ek soru cevaplaniyorsa eski yarim kayit silinir. Hata olursa yazilan metin kaybolmaz.
  const submit = async (description) => {
    const replacing = answeringId
    setPending(description)
    setDraft('')
    setError('')
    try {
      setCurrent(await createAnalysis(description))
      setAnsweringId(null)
      if (replacing) await deleteAnalysis(replacing).catch(() => {})
      refresh()
    } catch (e) {
      setError(e.message)
      setDraft(description)
    } finally {
      setPending(null)
    }
  }

  // Sistem ek bilgi istediginde eski metni kutuya koyar, kullanici altina cevabini yazar.
  const answerQuestions = () => {
    setDraft(`${current.description}\n\nEk bilgiler:\n`)
    setAnsweringId(current.id)
    focusComposer()
  }

  // Ust kisimdaki uyarilar: demo modu, bilgi tabani eksik veya API anahtari yok.
  const notices = []
  if (health?.demo_mode) {
    notices.push({
      tone: 'info',
      text: 'Demo modu açık. Model çağrılmıyor; geçerli her sistem tanımı için aynı örnek analiz gösteriliyor.',
    })
  }
  if (health && !health.knowledge_base.ready) {
    notices.push({
      tone: 'warning',
      text: 'Bilgi tabanı yüklenmemiş. backend/scripts/fetch_knowledge_base.py betiğini çalıştırın.',
    })
  }
  if (health && !health.api_key_configured && !health.demo_mode) {
    notices.push({
      tone: 'warning',
      text: 'ANTHROPIC_API_KEY tanımlı değil. Anahtarı .env dosyasına ekleyin veya DEMO_MODE=true yapın.',
    })
  }

  // Acik ya da bekleyen analiz yoksa karsilama ekrani gosterilir.
  const showWelcome = !current && !pending

  // Ekran duzeni: solda gecmis, sagda baslik, icerik ve altta giris kutusu.
  return (
    <div className="app">
      <Sidebar
        analyses={analyses}
        currentId={current?.id}
        health={health}
        open={drawerOpen}
        onClose={() => setDrawerOpen(false)}
        onNew={startNew}
        onOpen={open}
        onDelete={remove}
      />

      <div className="workspace">
        <header className="topbar no-print">
          <button className="icon-btn mobile-only" onClick={() => setDrawerOpen(true)} aria-label="Menüyü aç">
            <Icon name="menu" />
          </button>
          <span className="topbar-title">{current ? current.title : pending ? 'Analiz ediliyor' : 'Yeni analiz'}</span>
        </header>

        <main className="scroll" ref={scrollRef}>
          <div className={`container ${showWelcome ? 'container-center' : ''}`}>
            {notices.map((n) => (
              <div key={n.text} className={`notice notice-${n.tone} no-print`} role="status">
                <span>{n.text}</span>
              </div>
            ))}
            {error && (
              <div className="notice notice-error no-print" role="alert">
                <span>{error}</span>
                <button className="link-btn" onClick={() => setError('')}>
                  Kapat
                </button>
              </div>
            )}

            {showWelcome ? (
              <Welcome
                onPick={(text) => {
                  setDraft(text)
                  focusComposer()
                }}
              />
            ) : (
              <Conversation analysis={current} pending={pending} onAnswer={answerQuestions} />
            )}
          </div>
        </main>

        <div className="composer-dock no-print">
          <div className="container">
            <Composer
              ref={composerRef}
              value={draft}
              onChange={setDraft}
              onSubmit={submit}
              busy={Boolean(pending)}
              placeholder={
                answeringId
                  ? 'Soruları cevapla ve gönder…'
                  : current
                  ? 'Başka bir sistemi anlat…'
                  : 'Sistemini anlat: bileşenler, kullanıcılar, giriş yöntemi, verilerin saklandığı yerler…'
              }
            />
            <p className="composer-hint">Ctrl/⌘ + Enter ile gönder</p>
          </div>
        </div>
      </div>
    </div>
  )
}
