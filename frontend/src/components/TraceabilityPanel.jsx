import { RISK } from '../labels.js'
import { componentNames } from './util.js'

// Zincirde eksik halka varsa gosterilen isaret.
function Missing() {
  return <span className="missing">eksik</span>
}

// Izlenebilirlik sekmesi: bilesen -> tehdit -> gereksinim -> test zincirini tablo yapar.
export default function TraceabilityPanel({ analysis }) {
  const names = componentNames(analysis.system)
  // Her tehdit icin gereksinimleri, her gereksinim icin testleri bulup tablo satiri olusturur.
  const rows = analysis.threats.flatMap((threat) => {
    const requirements = analysis.requirements.filter((r) => r.threat_id === threat.id)
    if (requirements.length === 0) return [{ threat, requirement: null, tests: [] }]
    return requirements.map((requirement) => ({
      threat,
      requirement,
      tests: analysis.tests.filter((t) => t.requirement_id === requirement.id),
    }))
  })

  return (
    <>
      <p className="muted small panel-intro">Her satır bir zinciri gösterir: bileşen → tehdit → gereksinim → test senaryosu.</p>
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Bileşen</th>
              <th>Tehdit</th>
              <th>Risk</th>
              <th>Gereksinim</th>
              <th>ASVS</th>
              <th>Test</th>
            </tr>
          </thead>
          <tbody>
            {rows.map(({ threat, requirement, tests }) => (
              <tr key={`${threat.id}-${requirement?.id ?? 'none'}`}>
                <td>{names[threat.component_id] ?? threat.component_id}</td>
                <td>
                  <span className="id-tag">{threat.id}</span> {threat.title}
                </td>
                <td>
                  <span className={`risk-badge risk-${threat.risk}`}>{RISK[threat.risk]}</span>
                </td>
                <td>{requirement ? <span className="id-tag">{requirement.id}</span> : <Missing />}</td>
                <td className="mono">{requirement?.asvs_id ?? '—'}</td>
                <td>
                  {tests.length ? (
                    <span className="tag-row">
                      {tests.map((t) => (
                        <span key={t.id} className="id-tag">
                          {t.id}
                        </span>
                      ))}
                    </span>
                  ) : (
                    <Missing />
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  )
}
