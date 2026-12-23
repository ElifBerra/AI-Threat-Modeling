import Icon from './Icon.jsx'
import { COMPONENT_TYPE } from '../labels.js'
import { componentNames } from './util.js'

// Sistem modeli sekmesi: bilesenler, veri akislari, guven sinirlari ve kimlik dogrulama.
export default function SystemModelPanel({ analysis }) {
  const system = analysis.system
  const names = componentNames(system)

  return (
    <>
      <h3 className="panel-heading">Bileşenler</h3>
      <div className="component-grid">
        {system.components.map((c) => (
          <div key={c.id} className="component">
            <div>
              <div className="component-head">
                <strong>{c.name}</strong>
                <span className="id-tag">{c.id}</span>
              </div>
              <span className="type-tag">{COMPONENT_TYPE[c.type]}</span>
              {c.description && <p className="muted small">{c.description}</p>}
            </div>
          </div>
        ))}
      </div>

      {system.data_flows.length > 0 && (
        <>
          <h3 className="panel-heading">Veri akışları</h3>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Kimlik</th>
                  <th>Akış</th>
                  <th>Veri</th>
                  <th>Protokol</th>
                </tr>
              </thead>
              <tbody>
                {system.data_flows.map((f) => (
                  <tr key={f.id}>
                    <td>
                      <span className="id-tag">{f.id}</span>
                    </td>
                    <td>
                      <span className="flow">
                        {names[f.source] ?? f.source}
                        <Icon name="arrowRight" size={14} />
                        {names[f.target] ?? f.target}
                      </span>
                    </td>
                    <td>{f.data}</td>
                    <td>{f.protocol ? <span className="type-tag">{f.protocol}</span> : '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}

      {system.trust_boundaries.length > 0 && (
        <>
          <h3 className="panel-heading">Güven sınırları</h3>
          <div className="boundaries">
            {system.trust_boundaries.map((b) => (
              <div key={b.name} className="boundary">
                <strong>{b.name}</strong>
                <div className="tag-row">
                  {b.component_ids.map((id) => (
                    <span key={id} className="type-tag">
                      {names[id] ?? id}
                    </span>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </>
      )}

      <h3 className="panel-heading">Kimlik doğrulama</h3>
      <p>{system.authentication || 'Belirtilmedi'}</p>
    </>
  )
}
