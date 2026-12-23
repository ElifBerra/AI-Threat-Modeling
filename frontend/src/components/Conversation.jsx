import { useEffect, useState } from 'react'
import ResultView from './ResultView.jsx'
import { PIPELINE_STAGES } from '../labels.js'

// Her asama icin tahmini sure (saniye). Gosterge gercek ilerlemeyi degil, tahmini sureyi izler.
const STAGE_SECONDS = 12

// Analiz surerken asamalari ve gecen sureyi gosterir.
function Progress() {
  const [elapsed, setElapsed] = useState(0)

  useEffect(() => {
    const timer = setInterval(() => setElapsed((s) => s + 1), 1000)
    return () => clearInterval(timer)
  }, [])

  const stage = Math.min(Math.floor(elapsed / STAGE_SECONDS), PIPELINE_STAGES.length - 1)

  return (
    <div className="progress" role="status" aria-live="polite">
      <ol className="progress-steps">
        {PIPELINE_STAGES.map((label, index) => {
          const state = index < stage ? 'done' : index === stage ? 'active' : 'waiting'
          return (
            <li key={label} className={`progress-step ${state}`}>
              <span className="progress-marker" aria-hidden="true">
                {state === 'active' ? <span className="spinner small" /> : state === 'done' ? '✓' : index + 1}
              </span>
              {label}
            </li>
          )
        })}
      </ol>
      <p className="progress-note">
        {elapsed} sn · Analiz genellikle yarım ile bir dakika sürer
      </p>
    </div>
  )
}

// Ustte kullanicinin metni, altta ilerleme gostergesi ya da sonuc.
export default function Conversation({ analysis, pending, onAnswer }) {
  return (
    <div className="conversation">
      <p className="user-text">{pending ?? analysis.description}</p>
      {pending ? <Progress /> : <ResultView analysis={analysis} onAnswer={onAnswer} />}
    </div>
  )
}
