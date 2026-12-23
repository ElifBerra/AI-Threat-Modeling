"""Analizi Markdown raporuna cevirir (GET /api/analyses/{id}/export/markdown)."""

from app.pipeline.summary import RISK_LABELS
from app.schemas import STRIDE_LABELS, Analysis, AnalysisStatus

# Her raporun basindaki sabit uyari ("> " Markdown'da alinti kutusu demektir).
WARNING = "> Bu rapor yapay zekâ desteğiyle üretilmiştir. Bulgular uzman incelemesinden geçirilmeden kullanılmamalıdır."


def _cell(value: object) -> str:
    """Bir degeri Markdown tablo hucresi icin guvenli metne cevirir (| ve satir sonu tabloyu bozar)."""
    text = "" if value is None else str(value)
    return text.replace("|", "\\|").replace("\n", " ")


def _table(headers: list[str], rows: list[list[object]]) -> list[str]:
    """Baslik ve satirlardan Markdown tablosunun satirlarini uretir."""
    lines = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    lines += ["| " + " | ".join(_cell(v) for v in row) + " |" for row in rows]
    return lines


def to_markdown(analysis: Analysis) -> str:
    """Tum analizi tek bir Markdown metni olarak dondurur."""
    # Her raporda ortak baslangic: baslik, tarih/model, uyari ve kullanicinin sistem tanimi.
    lines = [
        f"# Tehdit Modelleme Raporu: {analysis.title}",
        "",
        f"Tarih: {analysis.created_at:%d.%m.%Y %H:%M} UTC · Model: {analysis.stats.model}",
        "",
        WARNING,
        "",
        "## Sistem tanımı",
        "",
        analysis.description,
        "",
    ]

    # Tamamlanmamis analizler icin kisa raporlar: durum basina yalnizca ilgili bolum yazilir.
    if analysis.status == AnalysisStatus.NEEDS_INFO:
        lines += ["## Tamamlayıcı sorular", ""] + [f"- {q}" for q in analysis.questions]
        return "\n".join(lines) + "\n"

    if analysis.status == AnalysisStatus.OFF_TOPIC:
        lines += ["## Sonuç", "", analysis.message or ""]
        return "\n".join(lines) + "\n"

    if analysis.status == AnalysisStatus.FAILED:
        lines += ["## Hata", "", f"{analysis.failed_stage}: {analysis.error}"]
        return "\n".join(lines) + "\n"

    # Buradan sonrasi tamamlanmis analiz. names: bilesen kimligi -> ad (tablolarda kimlik yerine ad gostermek icin).
    system = analysis.system
    names = {c.id: c.name for c in system.components}

    # Ozet ve sistem modeli (bilesenler, veri akislari, guven sinirlari, kimlik dogrulama).
    lines += ["## Özet", "", analysis.summary, "", "## Sistem modeli", ""]
    lines += _table(["Kimlik", "Bileşen", "Tür", "Açıklama"], [[c.id, c.name, c.type.value, c.description] for c in system.components])
    if system.data_flows:
        lines += ["", "### Veri akışları", ""]
        lines += _table(
            ["Kimlik", "Kaynak", "Hedef", "Veri", "Protokol"],
            [[f.id, names.get(f.source, f.source), names.get(f.target, f.target), f.data, f.protocol or "-"] for f in system.data_flows],
        )
    if system.trust_boundaries:
        lines += ["", "### Güven sınırları", ""]
        lines += [f"- {b.name}: {', '.join(names.get(c, c) for c in b.component_ids)}" for b in system.trust_boundaries]
    lines += ["", f"Kimlik doğrulama: {system.authentication or 'belirtilmedi'}", ""]

    # Tehditler: once ozet tablo, sonra her tehdidin aciklamasi.
    lines += ["## Tehditler", ""]
    lines += _table(
        ["Kimlik", "Bileşen", "STRIDE", "Tehdit", "CWE", "Risk"],
        [
            [t.id, names.get(t.component_id, t.component_id), " · ".join(s.value for s in t.stride), t.title, ", ".join(t.cwe_ids) or "-", RISK_LABELS[t.risk]]
            for t in analysis.threats
        ],
    )
    lines.append("")
    for t in analysis.threats:
        categories = ", ".join(STRIDE_LABELS[s] for s in t.stride)
        lines += [f"**{t.id} {t.title}** ({categories}): {t.description}", ""]

    # Guvenlik gereksinimleri (ASVS eslemesiyle).
    lines += ["## Güvenlik gereksinimleri", ""]
    lines += _table(
        ["Kimlik", "Tehdit", "Gereksinim", "ASVS 5.0"],
        [[r.id, r.threat_id, r.text, r.asvs_id or "-"] for r in analysis.requirements],
    )

    # Test senaryolari: her biri Gherkin kod blogu olarak yazilir.
    lines += ["", "## Test senaryoları", ""]
    for test in analysis.tests:
        lines += [
            f"### {test.id} {test.title}",
            "",
            f"Tehdit: {test.threat_id} · Gereksinim: {test.requirement_id}",
            "",
            f"Amaç: {test.objective}",
            "",
            "```gherkin",
            test.gherkin(),
            "```",
            "",
            f"Kontrol ettiği risk: {test.risk_checked}",
            "",
        ]

    # Izlenebilirlik tablosu: her satir bir zincir (bilesen -> tehdit -> gereksinim -> test).
    lines += ["## İzlenebilirlik tablosu", ""]
    # Gereksinimleri tehdit kimligine gore grupla.
    requirements_by_threat: dict[str, list] = {}
    for r in analysis.requirements:
        requirements_by_threat.setdefault(r.threat_id, []).append(r)
    rows = []
    for t in analysis.threats:
        # `or [None]`: tehdidin gereksinimi yoksa da satir yazilsin (bosluk "-" olarak gorunur).
        for r in requirements_by_threat.get(t.id, []) or [None]:
            tests = [x.id for x in analysis.tests if r and x.requirement_id == r.id]
            rows.append([names.get(t.component_id, t.component_id), t.id, r.id if r else "-", r.asvs_id if r and r.asvs_id else "-", ", ".join(tests) or "-"])
    lines += _table(["Bileşen", "Tehdit", "Gereksinim", "ASVS", "Test"], rows)

    # Dogrulama bolumu: kodun yaptigi kontrollerin sonuclari.
    v = analysis.validation
    lines += ["", "## Doğrulama", ""]
    lines.append(f"- İzlenebilirlik sorunları: {len(v.trace_issues)}")
    lines += [f"  - {i.message}" for i in v.trace_issues]
    lines.append(f"- STRIDE kapsamında karşılanmayan çiftler: {len(v.coverage_gaps)}")
    lines += [f"  - {names.get(g.component_id, g.component_id)} / {STRIDE_LABELS[g.stride]}" for g in v.coverage_gaps]
    lines.append(f"- Resmî listede bulunmadığı için çıkarılan referanslar: {len(v.rejected_references)}")
    lines += [f"  - {r.source_id}: {r.kind.upper()} {r.value}" for r in v.rejected_references]
    if v.not_applicable:
        lines.append("- Uygulanamaz bulunan STRIDE kategorileri:")
        lines += [f"  - {names.get(n.component_id, n.component_id)} / {n.stride.value}: {n.reason}" for n in v.not_applicable]

    # Calisma bilgisi: sure, model cagrisi, token tuketimi.
    s = analysis.stats
    lines += [
        "",
        "## Çalışma bilgisi",
        "",
        f"Süre: {s.duration_seconds} sn · Model çağrısı: {s.calls} · Yeniden deneme: {s.retries} · Girdi/çıktı token: {s.input_tokens}/{s.output_tokens}",
    ]
    return "\n".join(lines) + "\n"
