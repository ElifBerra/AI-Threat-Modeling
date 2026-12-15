"""Analiz özeti: sayılardan ve en riskli tehditlerden birkaç cümlelik metin kurar (modele sorulmaz)."""

from collections import Counter

from app.schemas import AnalysisResult, RiskLevel

# Risk seviyelerinin Türkçe adları (özet cümlelerinde ve raporlarda kullanılır).
RISK_LABELS = {
    RiskLevel.CRITICAL: "kritik",
    RiskLevel.HIGH: "yüksek",
    RiskLevel.MEDIUM: "orta",
    RiskLevel.LOW: "düşük",
}

# En ciddiden en hafife sıralama (öncelikli tehditleri seçmek için).
RISK_ORDER = [RiskLevel.CRITICAL, RiskLevel.HIGH, RiskLevel.MEDIUM, RiskLevel.LOW]


def build_summary(result: AnalysisResult) -> str:
    """Tamamlanmış bir analizin özet paragrafını üretir."""
    system = result.system
    if system is None:
        return ""

    # Her risk seviyesinden kaç tehdit var? Örn. "2 kritik, 5 yüksek, 7 orta".
    counts = Counter(t.risk for t in result.threats)
    risk_text = ", ".join(f"{counts[level]} {RISK_LABELS[level]}" for level in RISK_ORDER if counts[level])
    parts = [
        f"Sistemde {len(system.components)} bileşen ve {len(system.data_flows)} veri akışı belirlendi.",
        f"Bu bileşenler için {len(result.threats)} tehdit üretildi ({risk_text})." if result.threats else "Tehdit üretilmedi.",
    ]

    # Risk sırasına göre ilk üç tehdit: "Öncelikli tehditler" cümlesi.
    top = sorted(result.threats, key=lambda t: RISK_ORDER.index(t.risk))[:3]
    if top:
        names = "; ".join(
            f"{t.id} {t.title} ({system.component(t.component_id).name if system.component(t.component_id) else t.component_id})"
            for t in top
        )
        parts.append(f"Öncelikli tehditler: {names}.")

    parts.append(
        f"Tehditlere karşı {len(result.requirements)} güvenlik gereksinimi ve {len(result.tests)} test senaryosu hazırlandı."
    )

    # Doğrulama sonuçları: sorun varsa sayısını, yoksa "sorunsuz" cümlesini ekle.
    validation = result.validation
    if validation.trace_issues:
        parts.append(f"İzlenebilirlik kontrolünde {len(validation.trace_issues)} sorun bulundu.")
    else:
        parts.append("İzlenebilirlik kontrolü sorunsuz: her tehdidin gereksinimi ve testi var.")
    if validation.coverage_gaps:
        parts.append(f"STRIDE kural tabanında karşılanmayan {len(validation.coverage_gaps)} bileşen/kategori çifti kaldı.")
    if validation.rejected_references:
        parts.append(f"Resmî listelerde bulunmayan {len(validation.rejected_references)} CWE/ASVS numarası sonuçlardan çıkarıldı.")

    # Her özetin sonunda sabit uyarı.
    parts.append("Sonuçlar yapay zekâ tarafından üretilmiştir, uzman incelemesinden geçirilmelidir.")
    return " ".join(parts)
