"""Web API'nin giris noktasi (FastAPI uygulamasi).

Sunucu su komutla baslar:  uvicorn app.main:app
Bu dosya is yapmaz, isi dagitir: istekleri alir, ilgili sinifa (Pipeline, AnalysisStore,
export fonksiyonlari) iletir ve sonucu HTTP cevabina cevirir. Asil analiz mantigi
app/pipeline/ klasorundedir.
"""

from pathlib import Path

import anthropic
from fastapi import Depends, FastAPI, HTTPException, Response
from fastapi.middleware.cors import CORSMiddleware

from app.llm.client import LLMRefusal
from app.config import get_settings
from app.export.markdown import to_markdown
from app.export.pdf import FontsNotFound, to_pdf
from app.knowledge.base import KnowledgeBase
from app.pipeline.runner import Pipeline
from app.schemas import Analysis, AnalysisListItem, AnalysisRequest
from app.storage import AnalysisStore

# Ayarlar uygulama acilirken bir kez okunur.
settings = get_settings()

# Uygulama nesnesi. Baslik/aciklama otomatik API dokumaninda (/docs) gorunur.
app = FastAPI(
    title="AI Threat Modeling",
    description="Doğal dilde anlatılan sistemden tehdit, güvenlik gereksinimi ve test senaryosu üretir.",
    version="1.0.0",
)

# CORS: Tarayici, farkli adresten (or. localhost:5173) gelen sayfanin bu API'ye istek atmasini
# varsayilan olarak engeller. Burada yalnizca ayarlardaki arayuz adreslerine izin veriyoruz.
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Bellekte tutulan paylasilan nesneler (bilgi tabani, veritabani baglanti sinifi).
# Her istekte yeniden olusturmamak icin burada saklanir.
_state: dict[str, object] = {}


def get_knowledge_base() -> KnowledgeBase:
    """CWE/ASVS bilgi tabanini dondurur; yuklenmemisse (veya dosyalar sonradan indirildiyse) yukler."""
    kb = _state.get("kb")
    if not isinstance(kb, KnowledgeBase) or not kb.ready:
        kb = KnowledgeBase.load(Path(settings.knowledge_base_dir))
        _state["kb"] = kb
    return kb


def get_store() -> AnalysisStore:
    """Veritabani kayit nesnesini dondurur (ilk cagrida olusturur)."""
    store = _state.get("store")
    if not isinstance(store, AnalysisStore):
        store = AnalysisStore(settings.database_path)
        _state["store"] = store
    return store


def get_pipeline(kb: KnowledgeBase = Depends(get_knowledge_base)) -> Pipeline:
    """Analiz hattini kurar. Hangi modelin kullanilacagi (demo/gercek) burada secilir."""
    # Bilgi tabani bossa (CSV'ler indirilmemisse) calisamayiz: 503 = servis su an kullanilamiyor.
    if not kb.ready:
        raise HTTPException(
            status_code=503,
            detail="Bilgi tabanı yüklenmemiş. Önce scripts/fetch_knowledge_base.py betiğini çalıştırın.",
        )
    # Demo modu: gercek model yerine hazir ornek veri veren sahte istemci.
    if settings.demo_mode:
        from app.llm.demo_client import DemoClient

        return Pipeline(DemoClient(), kb, settings.max_retries, settings.max_parallel)
    # Gercek mod icin API anahtari sart.
    if not settings.anthropic_api_key:
        raise HTTPException(
            status_code=503,
            detail="ANTHROPIC_API_KEY tanımlı değil. Anahtarı .env dosyasına ekleyin veya DEMO_MODE=true ile demo modunu açın.",
        )

    # anthropic paketi yalnizca gercek modda gerektigi icin burada ice aktarilir.
    from app.llm.anthropic_client import AnthropicClient

    client = AnthropicClient(settings.anthropic_api_key, settings.model_name, settings.max_tokens)
    return Pipeline(client, kb, settings.max_retries, settings.max_parallel)


def _get_or_404(store: AnalysisStore, analysis_id: int) -> Analysis:
    """Analizi getirir; yoksa 404 (bulunamadi) hatasi firlatir. Birkac uc ortak kullanir."""
    analysis = store.get(analysis_id)
    if analysis is None:
        raise HTTPException(status_code=404, detail="Analiz bulunamadı")
    return analysis


@app.get("/api/health")
def health(kb: KnowledgeBase = Depends(get_knowledge_base)) -> dict:
    """Sistem durumu: arayuz bunu, anahtar/model/bilgi tabani hazir mi diye kontrol etmek icin kullanir."""
    return {
        "status": "ok",
        "model": "demo" if settings.demo_mode else settings.model_name,
        "demo_mode": settings.demo_mode,
        "api_key_configured": bool(settings.anthropic_api_key),  # anahtarin kendisi asla disari verilmez
        "knowledge_base": {"cwe": len(kb.cwe), "asvs": len(kb.asvs), "ready": kb.ready},
    }


@app.post("/api/analyses", response_model=Analysis)
def create_analysis(
    request: AnalysisRequest,
    pipeline: Pipeline = Depends(get_pipeline),
    store: AnalysisStore = Depends(get_store),
) -> Analysis:
    """Ana uc: sistem tanimini alir, analizi calistirir, sonucu kaydedip dondurur."""
    # request: govdedeki JSON; AnalysisRequest semasi metnin 5-8000 karakter oldugunu otomatik dogrular
    #          (uymuyorsa FastAPI kendisi 422 doner).
    # pipeline ve store: Depends sayesinde FastAPI tarafindan hazir verilir (bagimlilik enjeksiyonu).
    try:
        result = pipeline.run(request.description)
    except anthropic.APIError as error:
        # Anthropic tarafindaki sorunlar (gecersiz anahtar, kredi, hiz siniri...) 502 = "arka sunucu hatasi".
        raise HTTPException(status_code=502, detail=api_error_message(error)) from error
    except LLMRefusal as error:
        # Model, guvenlik siniflandiricilari nedeniyle yanit vermeyi reddetti.
        raise HTTPException(
            status_code=422,
            detail="Model bu isteği güvenlik nedeniyle yanıtlamadı. Sistem tanımını daha teknik ve nötr bir dille yeniden yazın.",
        ) from error
    return store.save(result)


def api_error_message(error: anthropic.APIError) -> str:
    """Anthropic hata turunu, kullaniciya ne yapmasi gerektigini soyleyen Turkce mesaja cevirir."""
    if isinstance(error, anthropic.AuthenticationError):
        return "Anthropic API anahtarı geçersiz. .env dosyasındaki ANTHROPIC_API_KEY değerini kontrol edin."
    if isinstance(error, anthropic.PermissionDeniedError):
        return "Bu API anahtarının seçilen modele erişim izni yok."
    if isinstance(error, anthropic.NotFoundError):
        return f"Model bulunamadı: {settings.model_name}. .env dosyasındaki MODEL_NAME değerini kontrol edin."
    if isinstance(error, anthropic.RateLimitError):
        return "Anthropic API istek sınırına ulaşıldı. Bir dakika bekleyip tekrar deneyin."
    if isinstance(error, anthropic.APIConnectionError):
        return "Anthropic API'ye bağlanılamadı. İnternet bağlantısını kontrol edin."
    # Kredi bitmesi ayri bir hata sinifi degil, mesaj metninden anlasilir.
    if "credit balance" in str(error).lower():
        return "Anthropic hesabında kredi yok. console.anthropic.com üzerinden kredi yükleyin."
    return f"Anthropic API hatası: {error}"


@app.get("/api/analyses", response_model=list[AnalysisListItem])
def list_analyses(store: AnalysisStore = Depends(get_store)) -> list[AnalysisListItem]:
    """Gecmis analizlerin kisa listesi (kenar cubugu icin)."""
    return store.list()


@app.get("/api/analyses/{analysis_id}", response_model=Analysis)
def get_analysis(analysis_id: int, store: AnalysisStore = Depends(get_store)) -> Analysis:
    """Tek bir analizin tamamini dondurur. {analysis_id} adresteki sayidir."""
    return _get_or_404(store, analysis_id)


@app.delete("/api/analyses/{analysis_id}", status_code=204)
def delete_analysis(analysis_id: int, store: AnalysisStore = Depends(get_store)) -> Response:
    """Analizi siler. 204 = "basarili, dondurulecek icerik yok"."""
    if not store.delete(analysis_id):
        raise HTTPException(status_code=404, detail="Analiz bulunamadı")
    return Response(status_code=204)


@app.get("/api/analyses/{analysis_id}/export/markdown")
def export_markdown(analysis_id: int, store: AnalysisStore = Depends(get_store)) -> Response:
    """Analizi Markdown raporu olarak indirtir."""
    analysis = _get_or_404(store, analysis_id)
    return Response(
        content=to_markdown(analysis),
        media_type="text/markdown; charset=utf-8",
        # attachment: tarayici icerigi sayfada gostermek yerine verilen adla dosya olarak indirir.
        headers={"Content-Disposition": f'attachment; filename="analiz-{analysis_id}.md"'},
    )


@app.get("/api/analyses/{analysis_id}/export/pdf")
def export_pdf(analysis_id: int, store: AnalysisStore = Depends(get_store)) -> Response:
    """Analizi PDF raporu olarak indirtir."""
    analysis = _get_or_404(store, analysis_id)
    try:
        content = to_pdf(analysis, settings.pdf_font_dir)
    except FontsNotFound as error:
        # Sunucuda DejaVu yazi tipleri yoksa Turkce karakterli PDF uretilemez.
        raise HTTPException(status_code=500, detail=str(error)) from error
    return Response(
        content=content,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="analiz-{analysis_id}.pdf"'},
    )


@app.get("/api/analyses/{analysis_id}/export/json")
def export_json(analysis_id: int, store: AnalysisStore = Depends(get_store)) -> Response:
    """Analizi ham JSON olarak indirtir (baska araclara aktarmak icin)."""
    analysis = _get_or_404(store, analysis_id)
    return Response(
        content=analysis.model_dump_json(indent=2),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="analiz-{analysis_id}.json"'},
    )
