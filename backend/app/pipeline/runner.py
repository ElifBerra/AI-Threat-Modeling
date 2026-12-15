"""Analiz hattının (pipeline) orkestratörü.

`Pipeline.run()` bir sistem tanımını dört aşamadan geçirir:
  1. Sistem modeli çıkarımı  (metin -> bileşenler, veri akışları, güven sınırları)
  2. Tehdit üretimi          (STRIDE kural tabanı + CWE doğrulaması + risk hesabı)
  3. Gereksinim üretimi      (her tehdit için ASVS 5.0 eşlemeli gereksinim)
  4. Test senaryosu üretimi  (her gereksinim için Gherkin testi)
Ardından kod, izlenebilirlik kontrolü yapar ve özet metnini üretir.

Model yalnızca metin üretir. Kimlik atama (T-01, G-01, TC-01), risk hesabı, referans doğrulama,
kapsam ve izlenebilirlik kontrolü modele bırakılmaz; bu dosyadaki Python kodu yapar.
"""

import math
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, TypeVar

from app.knowledge.base import KnowledgeBase, normalize_asvs_id
from app.knowledge.stride_rules import expected_pairs
from app.llm.client import LLMClient
from app.llm.structured import StageError, Usage, generate
from app.pipeline import prompts
from app.pipeline.summary import build_summary
from app.pipeline.traceability import check_traceability
from app.schemas import (
    AnalysisResult,
    AnalysisStatus,
    CoverageGap,
    ExtractionResult,
    NotApplicable,
    RejectedReference,
    Requirement,
    RequirementGeneration,
    RunStats,
    SecurityTest,
    SecurityTestGeneration,
    Stride,
    SystemModel,
    Threat,
    ThreatDraft,
    ThreatGeneration,
    risk_from,
)

# Aşama adları: hata mesajlarında ve "failed_stage" alanında görünür.
STAGE_SYSTEM = "sistem modeli çıkarımı"
STAGE_THREATS = "tehdit üretimi"
STAGE_REQUIREMENTS = "gereksinim üretimi"
STAGE_TESTS = "test senaryosu üretimi"

# Büyük sistemlerde her aşama parçalara bölünüp paralel çalıştırılır. Eşiğin altındaki
# sistemler tek çağrıyla işlenir. Parça sayısı çıktı uzunluğunu, yani süreyi belirler.
THREAT_SHARD_PAIRS = 10  # tehdit aşamasında bir parçadaki en fazla (bileşen, kategori) çifti sayısı
THREAT_SPLIT_ABOVE = 20  # çift sayısı bunu aşarsa tehdit aşaması parçalanır
ITEM_SHARD_SIZE = 6  # gereksinim/test aşamasında bir parçadaki yaklaşık kayıt sayısı
ITEM_SPLIT_ABOVE = 12  # kayıt sayısı bunu aşarsa gereksinim/test aşaması parçalanır

# T: herhangi bir tür (yardımcı fonksiyonların hangi tür listeyle çalışırsa onu döndürmesi için).
T = TypeVar("T")

# Konu dışı metinlere her zaman verilen sabit cevap (model tarafından değil, kod tarafından yazılır).
OFF_TOPIC_MESSAGE = "Üzgünüm, yalnızca analiz edilen sistemin güvenlik tehditleriyle ilgili sorulara yardımcı olabiliyorum."


def _uncovered(
    pairs: list[tuple[str, Stride]],
    threats: list[ThreatDraft],
    not_applicable: list[NotApplicable],
) -> list[tuple[str, Stride]]:
    """Kural tabanının zorunlu tuttuğu çiftlerden, ne tehditle ne "uygulanamaz" gerekçesiyle
    karşılanmamış olanları döndürür (kapsam boşluğu)."""
    # Bir çift, (bileşen, kategori) için en az bir tehdit yazıldıysa karşılanmış sayılır...
    covered = {(t.component_id, s) for t in threats for s in t.stride}
    # ...veya model "bu çift uygulanamaz" diye gerekçe yazdıysa.
    covered |= {(n.component_id, n.stride) for n in not_applicable}
    return [pair for pair in pairs if pair not in covered]


def _balanced(items: list[T], size: int, split_above: int) -> list[list[T]]:
    """Listeyi yaklaşık eşit parçalara böler; eşik altındaysa tek parça döndürür."""
    if len(items) <= split_above:
        return [items]
    # Kaç parça gerektiğini bul, sonra kayıtları parçalara olabildiğince eşit dağıt
    # (ör. 37 kayıt, hedef 10 -> 4 parça: 10, 9, 9, 9).
    count = math.ceil(len(items) / size)
    base, extra = divmod(len(items), count)
    shards, start = [], 0
    for index in range(count):
        end = start + base + (1 if index < extra else 0)
        shards.append(items[start:end])
        start = end
    return shards


def _pair_shards(pairs: list[tuple[str, Stride]]) -> list[list[tuple[str, Stride]]]:
    """Çiftleri bileşen sınırlarını bozmadan, yaklaşık eşit parçalara böler."""
    if len(pairs) <= THREAT_SPLIT_ABOVE:
        return [pairs]
    # Çiftleri bileşene göre grupla (aynı bileşenin çiftleri hep aynı parçada kalsın ki
    # model bir bileşeni bütün olarak değerlendirsin).
    groups: dict[str, list[tuple[str, Stride]]] = {}
    for pair in pairs:
        groups.setdefault(pair[0], []).append(pair)
    shards: list[list[tuple[str, Stride]]] = []
    current: list[tuple[str, Stride]] = []
    for group in groups.values():
        # Bu bileşeni eklemek parçayı sınırın üstüne çıkaracaksa mevcut parçayı kapat, yenisini aç.
        if current and len(current) + len(group) > THREAT_SHARD_PAIRS:
            shards.append(current)
            current = []
        current += group
    if current:
        shards.append(current)
    return shards


class Pipeline:
    def __init__(self, client: LLMClient, kb: KnowledgeBase, max_retries: int = 2, max_parallel: int = 8):
        self.client = client  # modelle konuşan istemci (gerçek, demo veya test için sahte)
        self.kb = kb  # CWE/ASVS bilgi tabanı (doğrulama için)
        self.max_retries = max_retries  # geçersiz çıktıda aşama başına en fazla yeniden deneme
        self.max_parallel = max(1, max_parallel)  # aynı anda en fazla paralel model çağrısı (en az 1)

    def _gather(self, usage: Usage, tasks: list[Callable[[Usage], T]]) -> list[T]:
        """Görevleri paralel çalıştırır; her görev kendi Usage nesnesini kullanır, sonra birleştirilir."""
        # Tek görev varsa iş parçacığı açmaya gerek yok, doğrudan çalıştır.
        if len(tasks) == 1:
            return [tasks[0](usage)]
        # Her görevin ayrı sayacı olur; aynı sayaca aynı anda yazılırsa veri yarışı (race condition) olur.
        usages = [Usage() for _ in tasks]
        results: list[T] = []
        error: Exception | None = None
        with ThreadPoolExecutor(max_workers=min(self.max_parallel, len(tasks))) as pool:
            futures = [pool.submit(task, local) for task, local in zip(tasks, usages)]
            # Sonuçlar gönderilme sırasıyla toplanır (sıra korunur).
            for future in futures:
                try:
                    results.append(future.result())
                except Exception as exc:  # noqa: BLE001 - ilk hata aşağıda yeniden fırlatılır
                    error = error or exc
        # Parçaların sayaçlarını ana sayaca ekle.
        for local in usages:
            usage.merge(local)
        # Bir parça başarısız olduysa ilk hatayı yukarı ilet (aşama başarısız sayılır).
        if error is not None:
            raise error
        return results

    def _generate(self, usage: Usage, stage: str, prompt: str, schema, hard=None, soft=None):
        """structured.generate() için kısayol: istemci, sistem istemi ve yeniden deneme sayısı sabittir."""
        return generate(
            self.client,
            usage,
            stage,
            prompts.SYSTEM_PROMPT,
            prompt,
            schema,
            hard_check=hard,
            soft_check=soft,
            max_retries=self.max_retries,
        )

    def run(self, description: str) -> AnalysisResult:
        """Tüm analizi çalıştırır ve AnalysisResult döndürür. Bir aşama düzeltilemezse bile
        istisna fırlatmaz; sonucu "failed" durumuyla ve hata bilgisiyle döndürür."""
        started = time.monotonic()
        usage = Usage()
        result = AnalysisResult(
            status=AnalysisStatus.COMPLETED,
            description=description.strip(),
            stats=RunStats(model=self.client.model),
        )

        try:
            # Aşama 1: metinden sistem modeli çıkar. Sonuç üç türden biri olabilir.
            extraction = self._generate(usage, STAGE_SYSTEM, prompts.extraction(result.description), ExtractionResult)
            if extraction.status == "off_topic":
                # Yazılım güvenliğiyle ilgisiz: sabit mesajla dur (tek model çağrısı harcandı).
                result.status = AnalysisStatus.OFF_TOPIC
                result.message = OFF_TOPIC_MESSAGE
            elif extraction.status == "needs_info":
                # Tanım yetersiz: en fazla 3 soruyla dur; kullanıcı cevaplayıp yeniden gönderir.
                result.status = AnalysisStatus.NEEDS_INFO
                result.questions = extraction.questions[:3]
            else:
                # Sistem anlaşıldı: sıradaki aşamalar birbirinin çıktısını kullanarak çalışır.
                system = extraction.system
                result.system = system
                self._threats(system, usage, result)
                self._requirements(system, usage, result)
                self._tests(usage, result)
                # Modele sormadan, kodla zincir kontrolü ve özet.
                result.validation.trace_issues = check_traceability(system, result.threats, result.requirements, result.tests)
                result.summary = build_summary(result)
        except StageError as exc:
            # Bir aşama tüm denemelere rağmen geçerli çıktı üretemedi: hatayı kaydet, çökme.
            result.status = AnalysisStatus.FAILED
            result.failed_stage = exc.stage
            result.error = exc.message
        finally:
            # Başarılı da olsa başarısız da olsa istatistikleri yaz.
            result.stats.duration_seconds = round(time.monotonic() - started, 2)
            result.stats.input_tokens = usage.input_tokens
            result.stats.output_tokens = usage.output_tokens
            result.stats.calls = usage.calls
            result.stats.retries = usage.retries

        return result

    def _threats(self, system: SystemModel, usage: Usage, result: AnalysisResult) -> None:
        """Aşama 2: tehditleri üretir, referansları doğrular, riski hesaplar ve sonucu `result` içine yazar."""
        # Kural tabanının zorunlu tuttuğu tüm (bileşen, STRIDE kategorisi) çiftleri.
        pairs = expected_pairs(system)
        known = {c.id for c in system.components}  # geçerli bileşen kimlikleri

        def references(generation: ThreatGeneration) -> list[str]:
            """Zorunlu kontrol: model var olmayan bir bileşen kimliği kullanmasın."""
            errors = [f"Bilinmeyen bileşen kimliği: {t.component_id}" for t in generation.threats if t.component_id not in known]
            errors += [f"not_applicable içinde bilinmeyen bileşen: {n.component_id}" for n in generation.not_applicable if n.component_id not in known]
            return errors

        def first_pass(generation: ThreatGeneration) -> list[str]:
            """Parçalanmamış (tek çağrılık) durumda ek olarak en az bir tehdit yazılmasını da iste."""
            errors = references(generation)
            if not generation.threats:
                errors.append("En az bir tehdit üretilmeli")
            return errors

        def shard_task(shard_pairs: list[tuple[str, Stride]]):
            """Bir çift parçası için, paralel çalıştırılabilecek bir görev (fonksiyon) üretir."""
            shard_components = {cid for cid, _ in shard_pairs}

            def task(local: Usage) -> ThreatGeneration:
                generation = self._generate(
                    local,
                    STAGE_THREATS,
                    prompts.threats(system, shard_pairs),
                    ThreatGeneration,
                    # Tüm bileşenleri kapsayan tek parçaysa "en az bir tehdit" şartı da aranır.
                    hard=first_pass if len(shard_components) == len(known) else references,
                )
                if len(shard_components) == len(known):
                    return generation
                # Parça, yalnızca kendi bileşenleri için yazmalı; başka parçanın alanına taşanları at.
                return ThreatGeneration(
                    threats=[t for t in generation.threats if t.component_id in shard_components],
                    not_applicable=[n for n in generation.not_applicable if n.component_id in shard_components],
                )

            return task

        # Parçaları paralel çalıştır ve sonuçları birleştir.
        generations = self._gather(usage, [shard_task(shard) for shard in _pair_shards(pairs)])
        drafts = [t for g in generations for t in g.threats]
        if not drafts:
            raise StageError(STAGE_THREATS, "En az bir tehdit üretilmeli")
        not_applicable = [n for g in generations for n in g.not_applicable]

        # Hâlâ karşılanmamış çift kaldıysa, yalnızca onlar için tek bir ek çağrı yap (ikinci geçiş).
        missing = _uncovered(pairs, drafts, not_applicable)
        if missing:
            try:
                extra = self._generate(
                    usage,
                    STAGE_THREATS,
                    prompts.missing_threats(system, missing, [d.title for d in drafts]),
                    ThreatGeneration,
                    hard=references,
                )
                drafts += extra.threats
                not_applicable += extra.not_applicable
            except StageError:
                # İkinci geçiş başarısız olursa analiz durmaz; kalan boşluklar raporlanır.
                pass
            missing = _uncovered(pairs, drafts, not_applicable)

        # Tehditleri bileşen sırasına göre diz (rapor düzenli görünsün, kimlikler deterministik olsun).
        order = {c.id: index for index, c in enumerate(system.components)}
        drafts.sort(key=lambda d: order[d.component_id])

        threats = []
        for index, draft in enumerate(drafts, start=1):
            # Kimliği kod verir: T-01, T-02, ...
            threat_id = f"T-{index:02d}"
            # CWE numaralarını resmî listeyle doğrula; olmayanları çıkar ve "reddedilenler"e yaz.
            valid = []
            for cwe in draft.cwe_ids:
                if self.kb.has_cwe(cwe):
                    valid.append(cwe)
                else:
                    result.validation.rejected_references.append(RejectedReference(source_id=threat_id, kind="cwe", value=cwe))
            threats.append(
                Threat(
                    **draft.model_dump(exclude={"cwe_ids"}),
                    cwe_ids=valid,
                    id=threat_id,
                    # Risk modele sorulmaz; olasılık ve etkiden matrisle hesaplanır.
                    risk=risk_from(draft.likelihood, draft.impact),
                )
            )

        result.threats = threats
        result.validation.not_applicable = not_applicable
        result.validation.coverage_gaps = [CoverageGap(component_id=cid, stride=stride) for cid, stride in missing]

    def _requirements(self, system: SystemModel, usage: Usage, result: AnalysisResult) -> None:
        """Aşama 3: her tehdit için gereksinim üretir ve ASVS maddesine eşler."""
        threat_ids = [t.id for t in result.threats]
        known = set(threat_ids)

        def hard(generation: RequirementGeneration) -> list[str]:
            """Zorunlu kontrol (tek çağrılık durum): bilinmeyen tehdit kimliği olmasın, her tehdidin gereksinimi olsun."""
            errors = [f"Bilinmeyen tehdit kimliği: {r.threat_id}" for r in generation.requirements if r.threat_id not in known]
            covered = {r.threat_id for r in generation.requirements}
            errors += [f"{tid} için gereksinim yazılmadı" for tid in threat_ids if tid not in covered]
            return errors

        def soft(generation: RequirementGeneration) -> list[str]:
            """Tercihli kontrol: ASVS numaraları resmî listede olsun. Değilse model, doğru maddelerin
            listesiyle uyarılır; düzelmezse numara aşağıda silinir (analiz yine de devam eder)."""
            errors = []
            for requirement in generation.requirements:
                if requirement.asvs_id and self.kb.find_asvs(requirement.asvs_id) is None:
                    errors.append(self._asvs_hint(requirement.asvs_id))
            return errors

        def shard_task(shard: list[Threat]):
            """Bir tehdit parçası için paralel çalışacak görev üretir."""
            shard_ids = [t.id for t in shard]

            def shard_hard(generation: RequirementGeneration) -> list[str]:
                """Parça için zorunlu kontrol: yalnızca bu parçanın tehditleri için ve hepsi için gereksinim yazılmalı."""
                errors = [f"Bilinmeyen tehdit kimliği: {r.threat_id}" for r in generation.requirements if r.threat_id not in set(shard_ids)]
                covered = {r.threat_id for r in generation.requirements}
                errors += [f"{tid} için gereksinim yazılmadı" for tid in shard_ids if tid not in covered]
                return errors

            def task(local: Usage) -> RequirementGeneration:
                return self._generate(
                    local,
                    STAGE_REQUIREMENTS,
                    prompts.requirements(system, shard, self.kb),
                    RequirementGeneration,
                    hard=shard_hard if len(result.threats) > ITEM_SPLIT_ABOVE else hard,
                    soft=soft,
                )

            return task

        shards = _balanced(result.threats, ITEM_SHARD_SIZE, ITEM_SPLIT_ABOVE)
        generations = self._gather(usage, [shard_task(shard) for shard in shards])

        # Parça sonuçlarını birleştirip tehdit sırasına göre diz; böylece G-01, G-02... sırası tehdit sırasını izler.
        order = {tid: index for index, tid in enumerate(threat_ids)}
        drafts = sorted((r for g in generations for r in g.requirements), key=lambda r: order[r.threat_id])

        requirements = []
        for index, draft in enumerate(drafts, start=1):
            requirement_id = f"G-{index:02d}"  # kimliği kod verir
            # ASVS numarasını resmî listede ara; bulunursa resmî metni de al.
            entry = self.kb.find_asvs(draft.asvs_id) if draft.asvs_id else None
            if draft.asvs_id and entry is None:
                # Model bir numara yazmış ama listede yok: sonuçtan çıkar ve raporla.
                result.validation.rejected_references.append(
                    RejectedReference(source_id=requirement_id, kind="asvs", value=draft.asvs_id)
                )
            requirements.append(
                Requirement(
                    id=requirement_id,
                    threat_id=draft.threat_id,
                    text=draft.text,
                    asvs_id=entry.id if entry else None,
                    asvs_text=entry.text if entry else None,
                )
            )
        result.requirements = requirements

    def _asvs_hint(self, value: str) -> str:
        """Geçersiz ASVS numarası için modele gösterilecek düzeltme ipucu: aynı bölümdeki gerçek maddeler."""
        parts = normalize_asvs_id(value).split(".")
        section_id = ".".join(parts[:2])  # "8.9.9" -> "8.9"
        options = self.kb.asvs_in_section(section_id)[:20]
        if options:
            listing = "; ".join(f"{e.id}: {e.text[:120]}" for e in options)
            return f"{value} ASVS 5.0 listesinde yok. {section_id} bölümündeki geçerli maddeler: {listing}"
        return f"{value} ASVS 5.0 listesinde yok ve {section_id} diye bir bölüm yok. Verilen bölüm listesinden seç veya null yaz."

    def _tests(self, usage: Usage, result: AnalysisResult) -> None:
        """Aşama 4: her gereksinim için Gherkin biçiminde test senaryosu üretir."""
        requirement_ids = [r.id for r in result.requirements]
        known = set(requirement_ids)

        def hard(generation: SecurityTestGeneration) -> list[str]:
            """Zorunlu kontrol (tek çağrılık durum): bilinmeyen gereksinim kimliği olmasın, her gereksinimin testi olsun."""
            errors = [f"Bilinmeyen gereksinim kimliği: {t.requirement_id}" for t in generation.test_cases if t.requirement_id not in known]
            covered = {t.requirement_id for t in generation.test_cases}
            errors += [f"{rid} için test senaryosu yazılmadı" for rid in requirement_ids if rid not in covered]
            return errors

        def shard_task(shard: list[Requirement]):
            """Bir gereksinim parçası için paralel çalışacak görev üretir."""
            shard_ids = {r.id for r in shard}

            def shard_hard(generation: SecurityTestGeneration) -> list[str]:
                """Parça için zorunlu kontrol: yalnızca bu parçanın gereksinimleri için ve hepsi için test yazılmalı."""
                errors = [f"Bilinmeyen gereksinim kimliği: {t.requirement_id}" for t in generation.test_cases if t.requirement_id not in shard_ids]
                covered = {t.requirement_id for t in generation.test_cases}
                errors += [f"{rid} için test senaryosu yazılmadı" for rid in sorted(shard_ids) if rid not in covered]
                return errors

            def task(local: Usage) -> SecurityTestGeneration:
                return self._generate(
                    local,
                    STAGE_TESTS,
                    prompts.security_tests(result.threats, shard),
                    SecurityTestGeneration,
                    hard=shard_hard if len(result.requirements) > ITEM_SPLIT_ABOVE else hard,
                )

            return task

        shards = _balanced(result.requirements, ITEM_SHARD_SIZE, ITEM_SPLIT_ABOVE)
        generations = self._gather(usage, [shard_task(shard) for shard in shards])

        # Testin bağlı olduğu tehdit, gereksinimin tehdit kimliğinden bulunur (modelden istenmez).
        threat_of = {r.id: r.threat_id for r in result.requirements}
        order = {rid: index for index, rid in enumerate(requirement_ids)}
        drafts = sorted((t for g in generations for t in g.test_cases), key=lambda t: order[t.requirement_id])
        result.tests = [
            SecurityTest(**draft.model_dump(), id=f"TC-{index:02d}", threat_id=threat_of[draft.requirement_id])
            for index, draft in enumerate(drafts, start=1)
        ]
