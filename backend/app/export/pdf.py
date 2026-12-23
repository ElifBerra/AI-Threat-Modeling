"""Analizi PDF raporuna cevirir (GET /api/analyses/{id}/export/pdf).

ReportLab kutuphanesi kullanilir. PDF, bir "hikaye" (story) listesiyle kurulur: basliklar,
paragraflar ve tablolar sirayla listeye eklenir, sonunda ReportLab bunlari sayfalara yerlestirir.
"""

from io import BytesIO
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.export.markdown import WARNING
from app.pipeline.summary import RISK_LABELS
from app.schemas import STRIDE_LABELS, Analysis, AnalysisStatus

# PDF'in varsayilan yazi tipleri Turkce karakterleri (s, g, I...) gostermez; bu yuzden DejaVu
# TrueType yazi tipleri kaydedilir. (kayit adi -> dosya adi)
FONT_FILES = {
    "Sans": "DejaVuSans.ttf",
    "Sans-Bold": "DejaVuSans-Bold.ttf",
    "Mono": "DejaVuSansMono.ttf",
}

# Rapor renkleri.
INK = colors.HexColor("#0f172a")  # ana metin
MUTED = colors.HexColor("#64748b")  # ikincil metin
LINE = colors.HexColor("#e2e8f0")  # tablo cizgileri
HEAD_BG = colors.HexColor("#f1f5f9")  # tablo baslik arka plani
ACCENT = colors.HexColor("#0e7490")  # bolum basliklari
# Risk seviyesine gore renk: kritik kirmizi, yuksek turuncu, orta sari, dusuk yesil.
RISK_COLORS = {
    "critical": colors.HexColor("#b91c1c"),
    "high": colors.HexColor("#c2410c"),
    "medium": colors.HexColor("#a16207"),
    "low": colors.HexColor("#15803d"),
}


class FontsNotFound(RuntimeError):
    """Yazi tipi dosyalari bulunamadi (main.py bunu kullaniciya anlasilir hata olarak dondurur)."""


def register_fonts(font_dir: str) -> None:
    """DejaVu yazi tiplerini ReportLab'e tanitir (zaten tanitildiysa tekrar yapmaz)."""
    if "Sans" in pdfmetrics.getRegisteredFontNames():
        return
    for name, file in FONT_FILES.items():
        path = Path(font_dir) / file
        if not path.exists():
            raise FontsNotFound(f"PDF için {path} yazı tipi bulunamadı.")
        pdfmetrics.registerFont(TTFont(name, str(path)))


def _styles() -> dict[str, ParagraphStyle]:
    """Raporda kullanilan metin stillerini (boyut, kalinlik, renk, bosluk) tanimlar."""
    base = ParagraphStyle("body", fontName="Sans", fontSize=9.5, leading=13.5, textColor=INK, alignment=TA_LEFT)
    return {
        "body": base,
        "small": ParagraphStyle("small", parent=base, fontSize=8, leading=11, textColor=MUTED),
        "cell": ParagraphStyle("cell", parent=base, fontSize=8.5, leading=11.5),  # tablo hucresi
        "cell_head": ParagraphStyle("cell_head", parent=base, fontName="Sans-Bold", fontSize=8, leading=11, textColor=MUTED),
        "title": ParagraphStyle("title", parent=base, fontName="Sans-Bold", fontSize=18, leading=23, spaceAfter=4),
        "h2": ParagraphStyle("h2", parent=base, fontName="Sans-Bold", fontSize=13, leading=17, spaceBefore=14, spaceAfter=6, textColor=ACCENT),
        "h3": ParagraphStyle("h3", parent=base, fontName="Sans-Bold", fontSize=10.5, leading=14, spaceBefore=8, spaceAfter=3),
        "code": ParagraphStyle("code", parent=base, fontName="Mono", fontSize=8.5, leading=12, backColor=HEAD_BG, borderPadding=6, leftIndent=6, rightIndent=6, spaceBefore=4, spaceAfter=8),
        "warning": ParagraphStyle("warning", parent=base, fontSize=8.5, leading=12, textColor=colors.HexColor("#92400e"), backColor=colors.HexColor("#fef3c7"), borderPadding=6, leftIndent=6, rightIndent=6, spaceBefore=6, spaceAfter=10),
    }


def _p(text: object, style: ParagraphStyle) -> Paragraph:
    """Metni paragrafa cevirir. escape(): <, >, & gibi karakterlerin ReportLab'in HTML benzeri
    bicimlendirmesiyle karismasini onler; satir sonlari <br/> olur."""
    return Paragraph(escape("" if text is None else str(text)).replace("\n", "<br/>"), style)


def _table(headers: list[str], rows: list[list[object]], widths: list[float], s: dict) -> Table:
    """Baslik satirli, cizgili bir tablo uretir. `widths`: sutun genislikleri; `s`: stiller."""
    data = [[_p(h, s["cell_head"]) for h in headers]]
    # Hucre zaten Paragraph ise (or. renkli risk etiketi) oldugu gibi, degilse paragrafa cevirerek ekle.
    data += [[cell if isinstance(cell, Paragraph) else _p(cell, s["cell"]) for cell in row] for row in rows]
    # repeatRows=1: tablo sayfa degistirirse baslik satiri yeni sayfada tekrarlanir.
    table = Table(data, colWidths=widths, repeatRows=1)
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), HEAD_BG),
                ("LINEBELOW", (0, 0), (-1, -1), 0.5, LINE),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    return table


def _risk(risk: str, s: dict) -> Paragraph:
    """Risk seviyesini, seviyeye uygun renkte kalin yazi olarak dondurur."""
    style = ParagraphStyle("risk", parent=s["cell"], fontName="Sans-Bold", textColor=RISK_COLORS[risk])
    return _p(RISK_LABELS[risk].capitalize(), style)


def _gherkin(text: str, s: dict) -> Paragraph:
    """Gherkin metnini sabit genislikli yaziyla gosterir; girintilerin kaybolmamasi icin bosluklar &nbsp; olur."""
    lines = escape(text).split("\n")
    html = "<br/>".join(line.replace(" ", "&nbsp;") for line in lines)
    return Paragraph(html, s["code"])


def _footer(canvas, doc) -> None:
    """Her sayfanin altina rapor adi ve sayfa numarasini cizer."""
    canvas.saveState()
    canvas.setFont("Sans", 7.5)
    canvas.setFillColor(MUTED)
    canvas.drawString(18 * mm, 10 * mm, "Yapay Zekâ Destekli Tehdit Modelleme")
    canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Sayfa {doc.page}")
    canvas.restoreState()


def to_pdf(analysis: Analysis, font_dir: str) -> bytes:
    """Analizin PDF raporunu bayt dizisi olarak dondurur."""
    register_fonts(font_dir)
    s = _styles()
    width = A4[0] - 36 * mm  # yazilabilir alan genisligi (sol ve sag 18'er mm kenar boslugu cikarildi)
    # Her raporun basi: baslik, tarih/model, uyari, sistem tanimi.
    story = [
        _p(f"Tehdit Modelleme Raporu: {analysis.title}", s["title"]),
        _p(f"Tarih: {analysis.created_at:%d.%m.%Y %H:%M} UTC · Model: {analysis.stats.model}", s["small"]),
        _p(WARNING.lstrip("> "), s["warning"]),
        _p("Sistem tanımı", s["h2"]),
        _p(analysis.description, s["body"]),
    ]

    # Duruma gore icerik: tamamlanmamis analizlerde kisa bolum, tamamlanmista tam rapor.
    if analysis.status == AnalysisStatus.NEEDS_INFO:
        story += [_p("Tamamlayıcı sorular", s["h2"])] + [_p(f"• {q}", s["body"]) for q in analysis.questions]
    elif analysis.status == AnalysisStatus.OFF_TOPIC:
        story += [_p("Sonuç", s["h2"]), _p(analysis.message, s["body"])]
    elif analysis.status == AnalysisStatus.FAILED:
        story += [_p("Hata", s["h2"]), _p(f"{analysis.failed_stage}: {analysis.error}", s["body"])]
    else:
        story += _completed(analysis, s, width)

    # Belgeyi bellekte (dosyaya yazmadan) olustur ve baytlarini dondur.
    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm,
        title=f"Tehdit Modelleme Raporu: {analysis.title}",
    )
    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
    return buffer.getvalue()


def _completed(analysis: Analysis, s: dict, width: float) -> list:
    """Tamamlanmis analizin tum bolumlerini (ozet, sistem modeli, tehditler, gereksinimler, testler,
    izlenebilirlik, dogrulama, calisma bilgisi) PDF ogeleri listesi olarak uretir."""
    system = analysis.system
    names = {c.id: c.name for c in system.components}  # bilesen kimligi -> ad
    story = [_p("Özet", s["h2"]), _p(analysis.summary, s["body"]), _p("Sistem modeli", s["h2"])]

    # Bilesen tablosu. Sutun genislikleri toplam genisligin oranlariyla verilir (toplam 1.0).
    story.append(
        _table(
            ["Kimlik", "Bileşen", "Tür", "Açıklama"],
            [[c.id, c.name, c.type.value, c.description] for c in system.components],
            [width * x for x in (0.1, 0.25, 0.17, 0.48)],
            s,
        )
    )
    if system.data_flows:
        story += [
            _p("Veri akışları", s["h3"]),
            _table(
                ["Kimlik", "Kaynak", "Hedef", "Veri", "Protokol"],
                [[f.id, names.get(f.source, f.source), names.get(f.target, f.target), f.data, f.protocol or "-"] for f in system.data_flows],
                [width * x for x in (0.1, 0.22, 0.22, 0.32, 0.14)],
                s,
            ),
        ]
    if system.trust_boundaries:
        story.append(_p("Güven sınırları", s["h3"]))
        story += [_p(f"• {b.name}: {', '.join(names.get(c, c) for c in b.component_ids)}", s["body"]) for b in system.trust_boundaries]
    story += [Spacer(1, 4), _p(f"Kimlik doğrulama: {system.authentication or 'belirtilmedi'}", s["body"])]

    # Tehditler: ozet tablo (risk renkli), ardindan her tehdidin aciklamasi.
    story.append(_p("Tehditler", s["h2"]))
    story.append(
        _table(
            ["Kimlik", "Bileşen", "STRIDE", "Tehdit", "CWE", "Risk"],
            [
                [t.id, names.get(t.component_id, t.component_id), ", ".join(STRIDE_LABELS[x] for x in t.stride), t.title, ", ".join(t.cwe_ids) or "-", _risk(t.risk, s)]
                for t in analysis.threats
            ],
            [width * x for x in (0.1, 0.15, 0.2, 0.3, 0.12, 0.13)],
            s,
        )
    )
    for t in analysis.threats:
        story.append(_p(f"{t.id} {t.title}", s["h3"]))
        story.append(_p(t.description, s["body"]))

    # Gereksinimler: ASVS maddesinin resmi metni de gosterilir.
    story.append(_p("Güvenlik gereksinimleri", s["h2"]))
    story.append(
        _table(
            ["Kimlik", "Tehdit", "Gereksinim", "ASVS 5.0"],
            [[r.id, r.threat_id, r.text, f"{r.asvs_id}\n{r.asvs_text or ''}" if r.asvs_id else "-"] for r in analysis.requirements],
            [width * x for x in (0.1, 0.1, 0.48, 0.32)],
            s,
        )
    )

    # Test senaryolari: KeepTogether, bir senaryonun iki sayfaya bolunmesini engeller.
    story.append(_p("Test senaryoları", s["h2"]))
    for test in analysis.tests:
        story.append(
            KeepTogether(
                [
                    _p(f"{test.id} {test.title}", s["h3"]),
                    _p(f"Tehdit: {test.threat_id} · Gereksinim: {test.requirement_id}", s["small"]),
                    _p(f"Amaç: {test.objective}", s["body"]),
                    _gherkin(test.gherkin(), s),
                    _p(f"Kontrol ettiği risk: {test.risk_checked}", s["small"]),
                ]
            )
        )

    # Izlenebilirlik tablosu (her satir bir zincir); eksik halka "eksik" yazisiyla gosterilir.
    story.append(_p("İzlenebilirlik tablosu", s["h2"]))
    rows = []
    for t in analysis.threats:
        requirements = [r for r in analysis.requirements if r.threat_id == t.id] or [None]
        for r in requirements:
            tests = [x.id for x in analysis.tests if r and x.requirement_id == r.id]
            rows.append([names.get(t.component_id, t.component_id), t.id, _risk(t.risk, s), r.id if r else "eksik", r.asvs_id if r and r.asvs_id else "-", ", ".join(tests) or "eksik"])
    story.append(_table(["Bileşen", "Tehdit", "Risk", "Gereksinim", "ASVS", "Test"], rows, [width * x for x in (0.24, 0.12, 0.14, 0.16, 0.14, 0.2)], s))

    # Dogrulama: izlenebilirlik sorunlari, kapsam bosluklari, reddedilen referanslar.
    v = analysis.validation
    story.append(_p("Doğrulama", s["h2"]))
    story.append(_p(f"İzlenebilirlik sorunları: {len(v.trace_issues)}", s["body"]))
    story += [_p(f"• {i.message}", s["small"]) for i in v.trace_issues]
    story.append(_p(f"STRIDE kapsamında karşılanmayan çiftler: {len(v.coverage_gaps)}", s["body"]))
    story += [_p(f"• {names.get(g.component_id, g.component_id)} / {STRIDE_LABELS[g.stride]}", s["small"]) for g in v.coverage_gaps]
    story.append(_p(f"Resmî listede bulunmadığı için çıkarılan referanslar: {len(v.rejected_references)}", s["body"]))
    story += [_p(f"• {r.source_id}: {r.kind.upper()} {r.value}", s["small"]) for r in v.rejected_references]

    # Calisma bilgisi: sure, cagri ve token sayilari.
    st = analysis.stats
    story += [
        _p("Çalışma bilgisi", s["h2"]),
        _p(f"Süre: {st.duration_seconds} sn · Model çağrısı: {st.calls} · Yeniden deneme: {st.retries} · Girdi/çıktı token: {st.input_tokens}/{st.output_tokens}", s["body"]),
    ]
    return story
