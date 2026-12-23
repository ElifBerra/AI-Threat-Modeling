import { STRIDE, TRACE_KIND } from '../labels.js'
import { componentNames } from './util.js'

// Tek bir kontrolun sonucunu 'Gecti' ya da sorun sayisiyla gosterir.
function Check({ title, count, okText, children }) {
  return (
    <div className={`check ${count ? 'check-warn' : 'check-ok'}`}>
      <div className="check-body">
        <h3>
          {title}
          <span className="check-count">{count ? `${count} sorun` : 'Geçti'}</span>
        </h3>
        {count ? children : <p className="muted small">{okText}</p>}
      </div>
    </div>
  )
}

// Dogrulama sekmesi: izlenebilirlik, STRIDE kapsami ve resmi listede olmayan CWE/ASVS numaralari.
export default function ValidationPanel({ analysis }) {
  const v = analysis.validation
  const names = componentNames(analysis.system)

  return (
    <div className="checks">
      <Check
        title="İzlenebilirlik kontrolü"
        count={v.trace_issues.length}
        okText="Kırık referans, gereksinimsiz veya testsiz tehdit yok."
      >
        <ul>
          {v.trace_issues.map((i) => (
            <li key={`${i.kind}-${i.ref}`}>
              <strong>{TRACE_KIND[i.kind]}</strong>: {i.message}
            </li>
          ))}
        </ul>
      </Check>

      <Check
        title="STRIDE kural tabanı kapsamı"
        count={v.coverage_gaps.length}
        okText="Kural tabanının zorunlu tuttuğu her bileşen/kategori çifti için tehdit üretildi ya da gerekçeyle uygulanamaz bulundu."
      >
        <ul>
          {v.coverage_gaps.map((g) => (
            <li key={`${g.component_id}-${g.stride}`}>
              {names[g.component_id] ?? g.component_id} · {g.stride} {STRIDE[g.stride]}
            </li>
          ))}
        </ul>
      </Check>

      <Check
        title="Resmî listede bulunmayan referanslar"
        count={v.rejected_references.length}
        okText="Modelin verdiği tüm CWE ve ASVS numaraları resmî listelerde bulundu."
      >
        <p className="muted small">Bu numaralar sonuçlara kaydedilmedi.</p>
        <ul>
          {v.rejected_references.map((r) => (
            <li key={`${r.source_id}-${r.value}`}>
              <span className="id-tag">{r.source_id}</span> {r.kind.toUpperCase()} {r.value}
            </li>
          ))}
        </ul>
      </Check>

      {v.not_applicable.length > 0 && (
        <div className="check check-neutral">
              <div className="check-body">
            <h3>Uygulanamaz bulunan STRIDE kategorileri</h3>
            <ul>
              {v.not_applicable.map((n) => (
                <li key={`${n.component_id}-${n.stride}`}>
                  {names[n.component_id] ?? n.component_id} · {n.stride} {STRIDE[n.stride]}: {n.reason}
                </li>
              ))}
            </ul>
          </div>
        </div>
      )}
    </div>
  )
}
