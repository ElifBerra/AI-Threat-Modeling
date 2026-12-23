// Sonuc ekrani: analizin durumuna gore soru, uyari, hata ya da tam rapor gosterir.
import { useState } from 'react'
import { exportUrl } from '../api.js'
import SystemModelPanel from './SystemModelPanel.jsx'
import ThreatsPanel from './ThreatsPanel.jsx'
import RequirementsPanel from './RequirementsPanel.jsx'
import TestsPanel from './TestsPanel.jsx'
import TraceabilityPanel from './TraceabilityPanel.jsx'
import ValidationPanel from './ValidationPanel.jsx'
import { RISK, RISK_ORDER } from '../labels.js'

// Rapordaki sekmeler ve her sekmenin icerigini cizen bilesen.
const TABS = [
  { id: 'threats', label: 'Tehditler', Panel: ThreatsPanel },
  { id: 'system', label: 'Sistem modeli', Panel: SystemModelPanel },
  { id: 'requirements', label: 'Gereksinimler', Panel: RequirementsPanel },
  { id: 'tests', label: 'Test senaryoları', Panel: TestsPanel },
  { id: 'trace', label: 'İzlenebilirlik', Panel: TraceabilityPanel },
  { id: 'validation', label: 'Doğrulama', Panel: ValidationPanel },
]

// Kullanilan model, sure, cagri ve token sayilari.
function Stats({ stats }) {
  const items = [
    ['Model', stats.model],
    ['Süre', `${stats.duration_seconds} sn`],
    ['Çağrı', stats.calls],
    ['Yeniden deneme', stats.retries],
    ['Token', `${stats.input_tokens.toLocaleString('tr-TR')} / ${stats.output_tokens.toLocaleString('tr-TR')}`],
  ]
  return (
    <dl className="stats">
      {items.map(([label, value]) => (
        <div key={label}>
          <dt>{label}</dt>
          <dd>{value}</dd>
        </div>
      ))}
    </dl>
  )
}

// Soru, konu disi ve hata durumlari icin ortak kutu.
function StateCard({ tone, title, children }) {
  return (
    <section className={`state state-${tone}`}>
      <h2>{title}</h2>
      {children}
    </section>
  )
}

// Tehditlerin risk seviyelerine gore dagilim cubugu.
function RiskBar({ threats }) {
  const total = threats.length || 1
  const counts = RISK_ORDER.map((risk) => [risk, threats.filter((t) => t.risk === risk).length])
  return (
    <div className="risk-overview">
      <div className="risk-bar" role="img" aria-label={counts.map(([r, c]) => `${RISK[r]}: ${c}`).join(', ')}>
        {counts.map(([risk, count]) =>
          count ? <span key={risk} className={`seg seg-${risk}`} style={{ flexGrow: count / total }} /> : null,
        )}
      </div>
      <ul className="risk-legend">
        {counts.map(([risk, count]) => (
          <li key={risk}>
            <span className={`legend-dot seg-${risk}`} />
            {RISK[risk]} <strong>{count}</strong>
          </li>
        ))}
      </ul>
    </div>
  )
}

export default function ResultView({ analysis, onAnswer }) {
  const [tab, setTab] = useState('threats')

  // 1. durum: aciklama eksik, sistem ek soru soruyor.
  if (analysis.status === 'needs_info') {
    return (
      <StateCard tone="info" title="Biraz daha bilgi gerekiyor">
        <p>Tehditlerin doğru çıkması için şu soruları cevaplaman yardımcı olur:</p>
        <ol className="questions">
          {analysis.questions.map((q) => (
            <li key={q}>{q}</li>
          ))}
        </ol>
        <button className="btn btn-primary" onClick={onAnswer}>
          Cevapları ekle
        </button>
      </StateCard>
    )
  }

  // 2. durum: istek yazilim sistemiyle ilgili degil.
  if (analysis.status === 'off_topic') {
    return (
      <StateCard tone="warning" title="Konu dışı istek">
        <p>{analysis.message}</p>
        <p className="muted">
          Analiz için bir yazılım sisteminin bileşenlerini, kullanıcılarını ve verilerini anlatan bir tanım yaz.
        </p>
      </StateCard>
    )
  }

  // 3. durum: model ciktisi semaya uymadi, analiz tamamlanamadi.
  if (analysis.status === 'failed') {
    return (
      <StateCard tone="error" title="Analiz tamamlanamadı">
        <p>
          <strong>{analysis.failed_stage}</strong> aşamasında model çıktısı yeniden denemelere rağmen şemaya uymadı.
        </p>
        <pre className="error-detail">{analysis.error}</pre>
        <Stats stats={analysis.stats} />
      </StateCard>
    )
  }

  // 4. durum: basarili analiz. Ozet sayilar hesaplanir.
  const validation = analysis.validation
  const issues = validation.trace_issues.length + validation.coverage_gaps.length
  const counts = [
    ['Bileşen', analysis.system.components.length],
    ['Tehdit', analysis.threats.length],
    ['Gereksinim', analysis.requirements.length],
    ['Test', analysis.tests.length],
    ['Doğrulama sorunu', issues],
  ]

  return (
    <article className="result">
      <header className="result-head">
        <h1 className="result-title">Tehdit modeli ve test senaryoları</h1>
        {/* Raporu JSON, Markdown veya PDF olarak indirme baglantilari. */}
        <div className="export no-print">
          <a className="btn btn-ghost" href={exportUrl(analysis.id, 'json')}>
JSON
          </a>
          <a className="btn btn-ghost" href={exportUrl(analysis.id, 'markdown')}>
Markdown
          </a>
          <a className="btn btn-ghost" href={exportUrl(analysis.id, 'pdf')}>
PDF
          </a>
        </div>
      </header>

      <dl className="metrics">
        {counts.map(([label, value]) => (
          <div key={label} className={label === 'Doğrulama sorunu' && value ? 'metric metric-warn' : 'metric'}>
            <dd>{value}</dd>
            <dt>{label}</dt>
          </div>
        ))}
      </dl>

      <RiskBar threats={analysis.threats} />

      <p className="summary">{analysis.summary}</p>
      <Stats stats={analysis.stats} />

      {/* Sekme dugmeleri. */}
      <div className="tabs no-print" role="tablist" aria-label="Analiz bölümleri">
        {TABS.map((t) => (
          <button
            key={t.id}
            role="tab"
            id={`tab-${t.id}`}
            aria-selected={tab === t.id}
            aria-controls={`panel-${t.id}`}
            className={`tab ${tab === t.id ? 'active' : ''}`}
            onClick={() => setTab(t.id)}
          >
            {t.label}
          </button>
        ))}
      </div>

      {/* Tum paneller cizilir, secili olmayan gizlenir (yazdirirken hepsi gorunsun diye). */}
      {TABS.map(({ id, label, Panel }) => (
        <section
          key={id}
          id={`panel-${id}`}
          role="tabpanel"
          aria-labelledby={`tab-${id}`}
          className={`panel ${tab === id ? '' : 'hidden'}`}
        >
          <h2 className="print-only">{label}</h2>
          <Panel analysis={analysis} />
        </section>
      ))}

      <p className="disclaimer">
        Bu sonuçlar yapay zekâ desteğiyle üretilmiştir. Kullanmadan önce bir güvenlik uzmanının incelemesi gerekir.
      </p>
    </article>
  )
}
