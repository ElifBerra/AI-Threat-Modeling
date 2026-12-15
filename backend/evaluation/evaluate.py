"""Değerlendirme betiği: pipeline'ı OWASP Juice Shop tanımında çalıştırıp elle hazırlanmış
referans tehdit listesiyle karşılaştırır ve başarı ölçütlerini raporlar.

Çalıştırma (backend/ klasöründen):
    python -m evaluation.evaluate                  # .env'deki modelle (gerçek API çağrısı, ücretli)
    python -m evaluation.evaluate --model <ad>     # farklı bir modelle
    python -m evaluation.evaluate --from-json x.json   # kayıtlı bir analizi yeniden puanla (ücretsiz)
Sonuçlar evaluation/results/ klasörüne JSON ve Markdown olarak yazılır.
"""

import argparse
import json
import sys
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path

# Bu dosya doğrudan çalıştırılabilsin diye backend/ klasörünü Python'un arama yoluna ekle (app paketini bulmak için).
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.schemas import AnalysisResult, AnalysisStatus, Threat  # noqa: E402

HERE = Path(__file__).resolve().parent


@dataclass
class ItemResult:
    """Bir referans maddenin sonucu: bulundu mu, hangi üretilen tehditler eşleşti?"""

    id: str
    title: str
    matched: bool
    matched_by: list[str]


@dataclass
class Metrics:
    """Tüm ölçütler (rapordaki tablonun satırları)."""

    status: str
    reference_items: int  # referans listedeki madde sayısı
    covered_items: int  # bunlardan kaçı üretilen tehditlerce bulundu
    coverage_rate: float  # kapsama oranı = bulunan / toplam
    threats: int
    requirements: int
    tests: int
    cwe_references: int  # modelin yazdığı toplam CWE numarası sayısı
    rejected_cwe: int  # resmî listede bulunmadığı için reddedilen CWE sayısı
    asvs_references: int
    rejected_asvs: int
    reference_validity_rate: float  # geçerli referans oranı (CWE + ASVS)
    trace_issues: int
    traceability_rate: float  # gereksinimi VE testi olan tehdit oranı
    stride_gaps: int  # karşılanmayan STRIDE çifti sayısı
    model_calls: int
    retries: int
    retry_rate: float  # yeniden deneme / çağrı: modelin ilk seferde ne kadar kurala uyduğunun göstergesi
    duration_seconds: float
    input_tokens: int
    output_tokens: int


def _matches(item: dict, threat: Threat) -> bool:
    """Üretilen bir tehdit, bir referans maddeyi karşılıyor mu?
    Kural: (1) ortak bir CWE numarası varsa, YA DA (2) ortak bir STRIDE kategorisi varsa
    VE tehdit metninde referansın anahtar kelimelerinden biri geçiyorsa."""
    if set(item["cwe"]) & set(threat.cwe_ids):
        return True
    text = f"{threat.title} {threat.description}".lower()
    shares_stride = bool({s.value for s in threat.stride} & set(item["stride"]))
    return shares_stride and any(keyword in text for keyword in item["keywords"])


def score(result: AnalysisResult, reference: dict) -> tuple[Metrics, list[ItemResult]]:
    """Bir analiz sonucunu referans listeyle karşılaştırıp ölçütleri hesaplar."""
    # Her referans madde için eşleşen tehditleri bul.
    items = []
    for item in reference["items"]:
        matched_by = [t.id for t in result.threats if _matches(item, t)]
        items.append(ItemResult(item["id"], item["title"], bool(matched_by), matched_by))

    # Referans geçerliliği: kabul edilen ve reddedilen CWE/ASVS numaralarını say.
    rejected = result.validation.rejected_references
    rejected_cwe = sum(1 for r in rejected if r.kind == "cwe")
    rejected_asvs = sum(1 for r in rejected if r.kind == "asvs")
    kept_cwe = sum(len(t.cwe_ids) for t in result.threats)
    kept_asvs = sum(1 for r in result.requirements if r.asvs_id)
    total_refs = kept_cwe + kept_asvs + rejected_cwe + rejected_asvs

    # İzlenebilirlik: hem gereksinimi hem testi olan tehditlerin sayısı.
    linked = {t.threat_id for t in result.tests} & {r.threat_id for r in result.requirements}
    traced = sum(1 for t in result.threats if t.id in linked)

    covered = sum(1 for i in items if i.matched)
    stats = result.stats
    metrics = Metrics(
        status=result.status.value,
        reference_items=len(items),
        covered_items=covered,
        coverage_rate=round(covered / len(items), 3) if items else 0.0,
        threats=len(result.threats),
        requirements=len(result.requirements),
        tests=len(result.tests),
        cwe_references=kept_cwe + rejected_cwe,
        rejected_cwe=rejected_cwe,
        asvs_references=kept_asvs + rejected_asvs,
        rejected_asvs=rejected_asvs,
        reference_validity_rate=round((kept_cwe + kept_asvs) / total_refs, 3) if total_refs else 0.0,
        trace_issues=len(result.validation.trace_issues),
        traceability_rate=round(traced / len(result.threats), 3) if result.threats else 0.0,
        stride_gaps=len(result.validation.coverage_gaps),
        model_calls=stats.calls,
        retries=stats.retries,
        retry_rate=round(stats.retries / stats.calls, 3) if stats.calls else 0.0,
        duration_seconds=stats.duration_seconds,
        input_tokens=stats.input_tokens,
        output_tokens=stats.output_tokens,
    )
    return metrics, items


def to_markdown(model: str, metrics: Metrics, items: list[ItemResult]) -> str:
    """Ölçütleri ve referans madde sonuçlarını Markdown rapora çevirir."""
    rows = [
        ("Referans tehdit kapsama oranı", f"{metrics.covered_items}/{metrics.reference_items} ({metrics.coverage_rate:.0%})"),
        ("Üretilen tehdit / gereksinim / test", f"{metrics.threats} / {metrics.requirements} / {metrics.tests}"),
        ("Geçerli referans oranı (CWE + ASVS)", f"{metrics.reference_validity_rate:.0%}"),
        ("Reddedilen CWE / ASVS numarası", f"{metrics.rejected_cwe} / {metrics.rejected_asvs}"),
        ("Gereksinimi ve testi olan tehdit oranı", f"{metrics.traceability_rate:.0%}"),
        ("İzlenebilirlik sorunu", str(metrics.trace_issues)),
        ("Karşılanmayan STRIDE çifti", str(metrics.stride_gaps)),
        ("Model çağrısı / yeniden deneme", f"{metrics.model_calls} / {metrics.retries} ({metrics.retry_rate:.0%})"),
        ("Süre", f"{metrics.duration_seconds} sn"),
        ("Girdi / çıktı token", f"{metrics.input_tokens} / {metrics.output_tokens}"),
    ]
    lines = [f"# Juice Shop değerlendirmesi: {model}", "", "| Ölçüt | Değer |", "|---|---|"]
    lines += [f"| {name} | {value} |" for name, value in rows]
    lines += ["", "## Referans listesi", "", "| Kimlik | Referans tehdit | Bulundu | Eşleşen tehditler |", "|---|---|---|---|"]
    lines += [f"| {i.id} | {i.title} | {'evet' if i.matched else 'hayır'} | {', '.join(i.matched_by) or '-'} |" for i in items]
    return "\n".join(lines) + "\n"


def run_pipeline(model: str) -> AnalysisResult:
    """Gerçek modelle pipeline'ı Juice Shop tanımı üzerinde çalıştırır (ücretli API çağrıları yapar)."""
    # Bu içe aktarmalar fonksiyonun içinde: --from-json ile çalışırken anthropic paketi gerekmesin.
    from app.config import get_settings
    from app.knowledge.base import KnowledgeBase
    from app.llm.anthropic_client import AnthropicClient
    from app.pipeline.runner import Pipeline

    settings = get_settings()
    if not settings.anthropic_api_key:
        raise SystemExit("ANTHROPIC_API_KEY tanımlı değil.")
    kb = KnowledgeBase.load(ROOT / settings.knowledge_base_dir)
    if not kb.ready:
        raise SystemExit("Bilgi tabanı yok. Önce scripts/fetch_knowledge_base.py çalıştırın.")
    client = AnthropicClient(settings.anthropic_api_key, model, settings.max_tokens)
    return Pipeline(client, kb, settings.max_retries).run((HERE / "juice_shop.md").read_text(encoding="utf-8"))


def main() -> int:
    parser = argparse.ArgumentParser(description="Hattı OWASP Juice Shop tanımında çalıştırıp referans listeyle karşılaştırır.")
    parser.add_argument("--model", help="Kullanılacak model; verilmezse .env içindeki MODEL_NAME")
    parser.add_argument("--from-json", type=Path, help="Hattı çalıştırmak yerine kayıtlı bir analiz JSON dosyasını puanla")
    args = parser.parse_args()

    # Sonucu ya kayıtlı bir JSON'dan oku (ücretsiz) ya da hattı çalıştırarak üret (ücretli).
    if args.from_json:
        result = AnalysisResult.model_validate_json(args.from_json.read_text(encoding="utf-8"))
    else:
        from app.config import get_settings

        result = run_pipeline(args.model or get_settings().model_name)

    model = result.stats.model
    reference = json.loads((HERE / "juice_shop_reference.json").read_text(encoding="utf-8"))
    metrics, items = score(result, reference)

    # Çıktıları evaluation/results/ altına, zaman damgalı dosya adlarıyla yaz (üç dosya: analiz, ölçütler, rapor).
    out_dir = HERE / "results"
    out_dir.mkdir(exist_ok=True)
    stem = f"{datetime.now():%Y%m%d-%H%M%S}-{model}"
    (out_dir / f"{stem}-analysis.json").write_text(result.model_dump_json(indent=2), encoding="utf-8")
    (out_dir / f"{stem}-metrics.json").write_text(
        json.dumps({"model": model, "metrics": asdict(metrics), "items": [asdict(i) for i in items]}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    report = to_markdown(model, metrics, items)
    (out_dir / f"{stem}-report.md").write_text(report, encoding="utf-8")

    print(report)
    # Analiz tamamlanmadıysa (needs_info, failed...) 1 ile çık: betiği çağıran araçlar hatayı fark etsin.
    if result.status != AnalysisStatus.COMPLETED:
        print(f"Analiz tamamlanmadı: {result.status.value} {result.error or result.questions}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
