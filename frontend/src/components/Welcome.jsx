import Logo from './Logo.jsx'
import { EXAMPLES } from '../labels.js'

// Karsilama ekrani: aciklama ve tiklayinca giris kutusuna yazilan hazir ornekler.
export default function Welcome({ onPick }) {
  return (
    <section className="welcome">
      <Logo size={64} />
      <h1>Hangi sistemi analiz edelim?</h1>
      <p className="welcome-lead">
        Sistemini kendi cümlelerinle anlat. Bileşenlerden test senaryolarına uzanan bir tehdit modeli çıkaralım.
      </p>

      <h2 className="section-label">Örnekler</h2>
      <ul className="examples">
        {EXAMPLES.map((example) => (
          <li key={example.title}>
            <button className="example" onClick={() => onPick(example.text)}>
              <strong>{example.title}</strong>
              <span>{example.text}</span>
            </button>
          </li>
        ))}
      </ul>
    </section>
  )
}
