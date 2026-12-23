"""Pipeline'in uctan uca testleri (sahte modelle, tum asamalar)."""

from app.pipeline.runner import Pipeline
from app.schemas import AnalysisStatus, Stride
from tests.conftest import PROFILE_DESCRIPTION, FakeClient, profile_system


def threat(component_id, stride, title, cwe=None, likelihood="medium", impact="medium"):
    """Sahte modelin dondurecegi tek bir tehdit taslagini (sozluk) kurar."""
    return {
        "component_id": component_id,
        "stride": stride,
        "title": title,
        "description": f"{title} açıklaması",
        "cwe_ids": cwe or [],
        "likelihood": likelihood,
        "impact": impact,
    }


# Sahte modelin tehdit asamasindaki ilk cevabi. Icinde bilerek bir uydurma CWE (CWE-99999) var.
# Kullanici (C-01) icin "uygulanamaz" denmis; veritabani (C-04) icin yalnizca T ve I yazilmis (R ve D eksik).
FIRST_THREATS = {
    "threats": [
        threat("C-03", ["I", "E"], "Başkasının profiline erişim", ["CWE-639"], "high", "high"),
        threat("C-03", ["S"], "Çalınan JWT ile oturum", ["CWE-287"], "medium", "high"),
        threat("C-03", ["D"], "Giriş ucuna yoğun istek", ["CWE-307", "CWE-99999"]),
        threat("C-02", ["T", "I"], "Profil alanında XSS", ["CWE-79"]),
        threat("C-04", ["I", "T"], "Veritabanında açık metin veri", []),
    ],
    "not_applicable": [
        {"component_id": "C-01", "stride": "S", "reason": "Kullanıcı kimliği API tarafında ele alındı"},
        {"component_id": "C-01", "stride": "R", "reason": "API kayıtlarında ele alındı"},
    ],
}

# Ikinci gecisin (eksik ciftler) cevabi. C-04 icin R eksik kalacak (kapsam boslugu olarak raporlanmali).
MISSING_THREATS = {
    "threats": [
        threat("C-03", ["T", "R"], "İşlem kaydı tutulmaması", ["CWE-778"]),
        threat("C-04", ["D"], "Bağlantı havuzunun tükenmesi", ["CWE-770"]),
        threat("C-02", ["S", "E"], "İstemci tarafı yetki kontrolüne güvenme", []),
    ],
    "not_applicable": [],
}


def requirements_payload(threat_ids, asvs="8.2.1"):
    """Her tehdit icin bir gereksinim cevabi kurar; yalnizca ilkine ASVS numarasi verilir."""
    return {"requirements": [{"threat_id": tid, "asvs_id": asvs if i == 0 else None, "text": f"{tid} gereksinimi"} for i, tid in enumerate(threat_ids)]}


def scenarios_payload(requirement_ids):
    """Her gereksinim icin bir test senaryosu cevabi kurar."""
    return {
        "test_cases": [
            {
                "requirement_id": rid,
                "title": f"{rid} testi",
                "objective": "Doğrulama",
                "given": ["Ön koşul"],
                "when": ["Adım"],
                "then": ["Beklenen sonuç"],
                "risk_checked": "Risk",
            }
            for rid in requirement_ids
        ]
    }


def test_full_pipeline(kb):
    """Tam akis: sistem cikarimi -> tehdit -> eksik cift -> gereksinim (ilk deneme hatali ASVS) -> test."""
    threat_ids = [f"T-{i:02d}" for i in range(1, 9)]
    client = FakeClient(
        [
            {"status": "ok", "questions": [], "system": profile_system()},
            FIRST_THREATS,
            MISSING_THREATS,
            requirements_payload(threat_ids, asvs="8.9.9"),  # gecersiz ASVS: model duzeltmeye cagrilmali
            requirements_payload(threat_ids, asvs="V8.2.1"),  # ikinci denemede gecerli
            scenarios_payload([f"G-{i:02d}" for i in range(1, 9)]),
        ]
    )

    result = Pipeline(client, kb).run(PROFILE_DESCRIPTION)

    assert result.status == AnalysisStatus.COMPLETED, result.error
    # Kimlikleri kod verir ve tehditler bilesen sirasina dizilir.
    assert [t.id for t in result.threats] == threat_ids
    assert [t.component_id for t in result.threats] == ["C-02", "C-02", "C-03", "C-03", "C-03", "C-03", "C-04", "C-04"]

    # Risk modele sorulmaz, matrisle hesaplanir: yuksek olasilik + yuksek etki = kritik.
    idor = next(t for t in result.threats if t.title == "Başkasının profiline erişim")
    assert idor.risk.value == "critical"
    assert idor.cwe_ids == ["CWE-639"]

    # Resmi (test) listede olmayan CWE'ler tehditten silinmeli ve "reddedilenler"e yazilmali.
    rejected = {(r.kind, r.value) for r in result.validation.rejected_references}
    assert ("cwe", "CWE-99999") in rejected
    assert ("cwe", "CWE-778") in rejected

    # Kural tabaninin istedigi ama hic karsilanmayan tek cift: veritabaninda inkar (R).
    gaps = {(g.component_id, g.stride) for g in result.validation.coverage_gaps}
    assert gaps == {("C-04", Stride.REPUDIATION)}

    # ASVS: gecerli numara kabul edilip resmi metni eklenmeli; yazilmamis olan bos kalmali.
    assert result.requirements[0].asvs_id == "8.2.1"
    assert result.requirements[0].asvs_text == "Test requirement B1"
    assert result.requirements[1].asvs_id is None

    assert len(result.tests) == 8
    assert result.tests[0].threat_id == result.requirements[0].threat_id
    assert result.validation.trace_issues == []
    assert "uzman incelemesinden" in result.summary
    assert result.stats.calls == 6
    assert result.stats.retries == 1  # yalnizca gereksinim asamasinda bir yeniden deneme


def test_needs_info_stops_after_extraction(kb):
    """Yetersiz tanimda hat ilk asamada durmali, sorulari dondurmeli, tehdit uretmemeli."""
    client = FakeClient([{"status": "needs_info", "questions": ["Veriler nerede saklanıyor?", "Giriş nasıl yapılıyor?"]}])
    result = Pipeline(client, kb).run("Bir web sitesi yapıyorum, güvenli mi?")
    assert result.status == AnalysisStatus.NEEDS_INFO
    assert len(result.questions) == 2
    assert result.threats == []


def test_stage_failure_is_reported(kb):
    """Model surekli bozuk cevap verirse analiz cokmemeli; "failed" durumu ve hangi asamada durdugu bildirilmeli."""
    client = FakeClient(["bozuk", "bozuk", "bozuk"])
    result = Pipeline(client, kb, max_retries=2).run(PROFILE_DESCRIPTION)
    assert result.status == AnalysisStatus.FAILED
    assert result.failed_stage == "sistem modeli çıkarımı"
    assert result.stats.calls == 3  # ilk deneme + 2 yeniden deneme
