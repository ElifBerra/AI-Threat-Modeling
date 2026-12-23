import { useMemo, useState } from 'react'
import { LEVEL, RISK, RISK_ORDER, STRIDE } from '../labels.js'
import { componentNames, cweUrl } from './util.js'

// Tehditler sekmesi: STRIDE kategorisine gore filtreleme ve riske gore siralama.
export default function ThreatsPanel({ analysis }) {
  const names = componentNames(analysis.system)
  const [sortByRisk, setSortByRisk] = useState(true)
  const [stride, setStride] = useState('')

  // Filtre veya siralama degisince liste yeniden hesaplanir.
  const threats = useMemo(() => {
    let list = analysis.threats.filter((t) => !stride || t.stride.includes(stride))
    if (sortByRisk) list = [...list].sort((a, b) => RISK_ORDER.indexOf(a.risk) - RISK_ORDER.indexOf(b.risk))
    return list
  }, [analysis.threats, sortByRisk, stride])

  // Her STRIDE harfinde kac tehdit oldugunu sayar.
  const countFor = (key) => analysis.threats.filter((t) => t.stride.includes(key)).length

  return (
    <>
      <div className="toolbar no-print">
        <div className="chip-group" role="group" aria-label="STRIDE filtresi">
          <button className={`filter-chip ${stride === '' ? 'on' : ''}`} aria-pressed={stride === ''} onClick={() => setStride('')}>
            Tümü <span className="count">{analysis.threats.length}</span>
          </button>
          {Object.entries(STRIDE).map(([key, label]) => (
            <button
              key={key}
              className={`filter-chip ${stride === key ? 'on' : ''}`}
              aria-pressed={stride === key}
              onClick={() => setStride(stride === key ? '' : key)}
            >
              <span className="stride-letter">{key}</span>
              {label}
              <span className="count">{countFor(key)}</span>
            </button>
          ))}
        </div>
        <label className="switch">
          <input type="checkbox" checked={sortByRisk} onChange={(e) => setSortByRisk(e.target.checked)} />
          <span className="switch-track" aria-hidden="true" />
          Riske göre sırala
        </label>
      </div>

      {threats.length === 0 ? (
        <p className="empty">Bu kategoride tehdit yok.</p>
      ) : (
        <ul className="threat-list">
          {threats.map((t) => (
            <li key={t.id} className={`threat risk-edge-${t.risk}`}>
              <div className="threat-top">
                <span className="id-tag">{t.id}</span>
                <span className="threat-component">{names[t.component_id] ?? t.component_id}</span>
                <span className={`risk-badge risk-${t.risk}`}>{RISK[t.risk]}</span>
              </div>
              <h3 className="threat-title">{t.title}</h3>
              <p className="threat-desc">{t.description}</p>
              <div className="threat-meta">
                {t.stride.map((s) => (
                  <span key={s} className="stride-tag">
                    {s} · {STRIDE[s]}
                  </span>
                ))}
                {t.cwe_ids.map((c) => (
                  <a key={c} className="cwe-link" href={cweUrl(c)} target="_blank" rel="noreferrer">
                    {c}
                  </a>
                ))}
                <span className="meta-text">
                  Olasılık <strong>{LEVEL[t.likelihood]}</strong> · Etki <strong>{LEVEL[t.impact]}</strong>
                </span>
              </div>
            </li>
          ))}
        </ul>
      )}
    </>
  )
}
