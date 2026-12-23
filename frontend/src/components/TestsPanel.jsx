// Test senaryolari sekmesi. Senaryolar Gherkin bicimindedir:
// given (on kosul), when (eylem), then (beklenen sonuc).
const KEYWORDS = [
  ['given', 'Diyelim ki'],
  ['when', 'Eğer ki'],
  ['then', 'O zaman'],
]

// Tek bir senaryoyu anahtar kelimeleriyle yazar; ayni turdeki ek adimlar 'Ve' ile baslar.
function Gherkin({ test }) {
  return (
    <pre className="gherkin">
      <span className="kw">Senaryo:</span> {test.title}
      {KEYWORDS.flatMap(([field, keyword]) =>
        test[field].map((step, index) => (
          <span key={`${field}-${index}`}>
            {'\n  '}
            <span className={index === 0 ? `kw kw-${field}` : 'kw kw-and'}>{index === 0 ? keyword : 'Ve'}</span> {step}
          </span>
        )),
      )}
    </pre>
  )
}

// Tum test senaryolarini tehdit ve gereksinim baglantilariyla listeler.
export default function TestsPanel({ analysis }) {
  return (
    <div className="tests">
      {analysis.tests.map((t) => (
        <article key={t.id} className="test">
          <header className="test-head">
            <span className="id-tag">{t.id}</span>
            <h3>{t.title}</h3>
          </header>
          <div className="test-links">
            <span>
              Tehdit <span className="id-tag subtle">{t.threat_id}</span>
            </span>
            <span>
              Gereksinim <span className="id-tag subtle">{t.requirement_id}</span>
            </span>
          </div>
          <p className="small">
            <strong>Amaç:</strong> {t.objective}
          </p>
          <Gherkin test={t} />
          <p className="small muted">
            <strong>Kontrol ettiği risk:</strong> {t.risk_checked}
          </p>
        </article>
      ))}
    </div>
  )
}
