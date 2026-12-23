// Gereksinimler sekmesi: her guvenlik gereksinimi, bagli oldugu tehdit ve OWASP ASVS maddesi.
export default function RequirementsPanel({ analysis }) {
  const threats = Object.fromEntries(analysis.threats.map((t) => [t.id, t]))

  return (
    <ul className="req-list">
      {analysis.requirements.map((r) => (
        <li key={r.id} className="req">
          <div className="req-main">
            <div className="threat-top">
              <span className="id-tag">{r.id}</span>
              <span className="muted small">
                <span className="id-tag subtle">{r.threat_id}</span> {threats[r.threat_id]?.title}
              </span>
            </div>
            <p className="req-text">{r.text}</p>
          </div>
          <div className="asvs">
            {r.asvs_id ? (
              <>
                <span className="asvs-id">ASVS {r.asvs_id}</span>
                <p className="muted small">{r.asvs_text}</p>
              </>
            ) : (
              <span className="muted small">ASVS eşlemesi yok</span>
            )}
          </div>
        </li>
      ))}
    </ul>
  )
}
