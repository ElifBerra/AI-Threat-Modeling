// Sol menu: yeni analiz dugmesi ve gecmis analizlerin listesi.
import Icon from './Icon.jsx'
import Logo from './Logo.jsx'
import { STATUS } from '../labels.js'

const DAY = 24 * 60 * 60 * 1000

// Analizleri tarihe gore 'Bugun', 'Son 7 gun' ve 'Daha once' diye gruplar.
function groupByDate(analyses) {
  const startOfToday = new Date()
  startOfToday.setHours(0, 0, 0, 0)
  const groups = [
    ['Bugün', (d) => d >= startOfToday],
    ['Son 7 gün', (d) => d >= new Date(startOfToday - 6 * DAY)],
    ['Daha önce', () => true],
  ]
  const result = groups.map(([label]) => ({ label, items: [] }))
  for (const analysis of analyses) {
    const date = new Date(analysis.created_at)
    const index = groups.findIndex(([, test]) => test(date))
    result[index].items.push(analysis)
  }
  return result.filter((g) => g.items.length)
}

// Konu disi istekler gecmiste listelenmez.
export default function Sidebar({ analyses, currentId, health, open, onClose, onNew, onOpen, onDelete }) {
  return (
    <>
      <div className={`scrim ${open ? 'visible' : ''}`} onClick={onClose} aria-hidden="true" />
      <aside className={`sidebar no-print ${open ? 'open' : ''}`} aria-label="Analiz geçmişi">
        <div className="brand">
          <Logo size={34} />
          <span className="brand-name">Tehdit Modelleme</span>
          <button className="icon-btn mobile-only" onClick={onClose} aria-label="Menüyü kapat">
            <Icon name="close" />
          </button>
        </div>

        <div className="sidebar-head">
          <button className="new-btn" onClick={onNew}>
            <Icon name="plus" size={16} />
            Yeni analiz
          </button>
        </div>

        <nav className="history">
          {analyses.every((a) => a.status === 'off_topic') && <p className="history-empty">Henüz analiz yok.</p>}
          {groupByDate(analyses.filter((a) => a.status !== 'off_topic')).map((group) => (
            <section key={group.label}>
              <h2 className="history-label">{group.label}</h2>
              <ul>
                {group.items.map((a) => (
                  <li key={a.id} className={a.id === currentId ? 'active' : ''}>
                    <button className="history-item" onClick={() => onOpen(a.id)} title={a.title}>
                      <span className={`status-dot dot-${a.status}`} aria-label={STATUS[a.status]} role="img" />
                      <span className="history-title">{a.title}</span>
                    </button>
                    <button className="history-delete" onClick={() => onDelete(a.id)} aria-label={`${a.title} analizini sil`}>
                      <Icon name="trash" size={16} />
                    </button>
                  </li>
                ))}
              </ul>
            </section>
          ))}
        </nav>

        {!health && <p className="sidebar-note">Sunucuya ulaşılamıyor</p>}
      </aside>
    </>
  )
}
