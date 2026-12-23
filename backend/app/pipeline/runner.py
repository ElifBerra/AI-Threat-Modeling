"""Analiz hattinin (pipeline) orkestratoru.

`Pipeline.run()` bir sistem tanimini dort asamadan gecirir:
  1. Sistem modeli cikarimi  (metin -> bilesenler, veri akislari, guven sinirlari)
  2. Tehdit uretimi          (STRIDE kural tabani + CWE dogrulamasi + risk hesabi)
  3. Gereksinim uretimi      (her tehdit icin ASVS 5.0 eslemeli gereksinim)
  4. Test senaryosu uretimi  (her gereksinim icin Gherkin testi)
Ardindan kod, izlenebilirlik kontrolu yapar ve ozet metnini uretir.

Model yalnizca metin uretir. Kimlik atama (T-01, G-01, TC-01), risk hesabi, referans dogrulama,
kapsam ve izlenebilirlik kontrolu modele birakilmaz; bu dosyadaki Python kodu yapar.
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

# Asama adlari: hata mesajlarinda ve "failed_stage" alaninda gorunur.
STAGE_SYSTEM = "sistem modeli çıkarımı"
STAGE_THREATS = "tehdit üretimi"
STAGE_REQUIREMENTS = "gereksinim üretimi"
STAGE_TESTS = "test senaryosu üretimi"

# Buyuk sistemlerde her asama parcalara bolunup paralel calistirilir. Esigin altindaki
# sistemler tek cagriyla islenir. Parca sayisi cikti uzunlugunu, yani sureyi belirler.
THREAT_SHARD_PAIRS = 10  # tehdit asamasinda bir parcadaki en fazla (bilesen, kategori) cifti sayisi
THREAT_SPLIT_ABOVE = 20  # cift sayisi bunu asarsa tehdit asamasi parcalanir
ITEM_SHARD_SIZE = 6  # gereksinim/test asamasinda bir parcadaki yaklasik kayit sayisi
ITEM_SPLIT_ABOVE = 12  # kayit sayisi bunu asarsa gereksinim/test asamasi parcalanir

# T: herhangi bir tur (yardimci fonksiyonlarin hangi tur listeyle calisirsa onu dondurmesi icin).
T = TypeVar("T")

# Konu disi metinlere her zaman verilen sabit cevap (model tarafindan degil, kod tarafindan yazilir).
OFF_TOPIC_MESSAGE = "Üzgünüm, yalnızca analiz edilen sistemin güvenlik tehditleriyle ilgili sorulara yardımcı olabiliyorum."


def _uncovered(
    pairs: list[tuple[str, Stride]],
    threats: list[ThreatDraft],
    not_applicable: list[NotApplicable],
) -> list[tuple[str, Stride]]:
    """Kural tabaninin zorunlu tuttugu ciftlerden, ne tehditle ne "uygulanamaz" gerekcesiyle
    karsilanmamis olanlari dondurur (kapsam boslugu)."""
    # Bir cift, (bilesen, kategori) icin en az bir tehdit yazildiysa karsilanmis sayilir...
    covered = {(t.component_id, s) for t in threats for s in t.stride}
    # ...veya model "bu cift uygulanamaz" diye gerekce yazdiysa.
    covered |= {(n.component_id, n.stride) for n in not_applicable}
    return [pair for pair in pairs if pair not in covered]


def _balanced(items: list[T], size: int, split_above: int) -> list[list[T]]:
    """Listeyi yaklasik esit parcalara boler; esik altindaysa tek parca dondurur."""
    if len(items) <= split_above:
        return [items]
    # Kac parca gerektigini bul, sonra kayitlari parcalara olabildigince esit dagit
    # (or. 37 kayit, hedef 10 -> 4 parca: 10, 9, 9, 9).
    count = math.ceil(len(items) / size)
    base, extra = divmod(len(items), count)
    shards, start = [], 0
    for index in range(count):
        end = start + base + (1 if index < extra else 0)
        shards.append(items[start:end])
        start = end
    return shards


def _pair_shards(pairs: list[tuple[str, Stride]]) -> list[list[tuple[str, Stride]]]:
    """Ciftleri bilesen sinirlarini bozmadan, yaklasik esit parcalara boler."""
    if len(pairs) <= THREAT_SPLIT_ABOVE:
        return [pairs]
    # Ciftleri bilesene gore grupla (ayni bilesenin ciftleri hep ayni parcada kalsin ki
    # model bir bileseni butun olarak degerlendirsin).
    groups: dict[str, list[tuple[str, Stride]]] = {}
    for pair in pairs:
        groups.setdefault(pair[0], []).append(pair)
    shards: list[list[tuple[str, Stride]]] = []
    current: list[tuple[str, Stride]] = []
    for group in groups.values():
        # Bu bileseni eklemek parcayi sinirin ustune cikaracaksa mevcut parcayi kapat, yenisini ac.
        if current and len(current) + len(group) > THREAT_SHARD_PAIRS:
            shards.append(current)
            current = []
        current += group
    if current:
        shards.append(current)
    return shards


class Pipeline:
    def __init__(self, client: LLMClient, kb: KnowledgeBase, max_retries: int = 2, max_parallel: int = 8):
        self.client = client  # modelle konusan istemci (gercek, demo veya test icin sahte)
        self.kb = kb  # CWE/ASVS bilgi tabani (dogrulama icin)
        self.max_retries = max_retries  # gecersiz ciktida asama basina en fazla yeniden deneme
        self.max_parallel = max(1, max_parallel)  # ayni anda en fazla paralel model cagrisi (en az 1)

    def _gather(self, usage: Usage, tasks: list[Callable[[Usage], T]]) -> list[T]:
        """Gorevleri paralel calistirir; her gorev kendi Usage nesnesini kullanir, sonra birlestirilir."""
        # Tek gorev varsa is parcacigi acmaya gerek yok, dogrudan calistir.
        if len(tasks) == 1:
            return [tasks[0](usage)]
        # Her gorevin ayri sayaci olur; ayni sayaca ayni anda yazilirsa veri yarisi (race condition) olur.
        usages = [Usage() for _ in tasks]
        results: list[T] = []
        error: Exception | None = None
        with ThreadPoolExecutor(max_workers=min(self.max_parallel, len(tasks))) as pool:
            futures = [pool.submit(task, local) for task, local in zip(tasks, usages)]
            # Sonuclar gonderilme sirasiyla toplanir (sira korunur).
            for future in futures:
                try:
                    results.append(future.result())
                except Exception as exc:  # noqa: BLE001 - ilk hata asagida yeniden firlatilir
                    error = error or exc
        # Parcalarin sayaclarini ana sayaca ekle.
        for local in usages:
            usage.merge(local)
        # Bir parca basarisiz olduysa ilk hatayi yukari ilet (asama basarisiz sayilir).
        if error is not None:
            raise error
        return results

    def _generate(self, usage: Usage, stage: str, prompt: str, schema, hard=None, soft=None):
        """structured.generate() icin kisayol: istemci, sistem istemi ve yeniden deneme sayisi sabittir."""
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
        """Tum analizi calistirir ve AnalysisResult dondurur. Bir asama duzeltilemezse bile
        istisna firlatmaz; sonucu "failed" durumuyla ve hata bilgisiyle dondurur."""
        started = time.monotonic()
        usage = Usage()
        result = AnalysisResult(
            status=AnalysisStatus.COMPLETED,
            description=description.strip(),
            stats=RunStats(model=self.client.model),
        )

        try:
            # Asama 1: metinden sistem modeli cikar. Sonuc uc turden biri olabilir.
            extraction = self._generate(usage, STAGE_SYSTEM, prompts.extraction(result.description), ExtractionResult)
            if extraction.status == "off_topic":
                # Yazilim guvenligiyle ilgisiz: sabit mesajla dur (tek model cagrisi harcandi).
                result.status = AnalysisStatus.OFF_TOPIC
                result.message = OFF_TOPIC_MESSAGE
            elif extraction.status == "needs_info":
                # Tanim yetersiz: en fazla 3 soruyla dur; kullanici cevaplayip yeniden gonderir.
                result.status = AnalysisStatus.NEEDS_INFO
                result.questions = extraction.questions[:3]
            else:
                # Sistem anlasildi: siradaki asamalar birbirinin ciktisini kullanarak calisir.
                system = extraction.system
                result.system = system
                self._threats(system, usage, result)
                self._requirements(system, usage, result)
                self._tests(usage, result)
                # Modele sormadan, kodla zincir kontrolu ve ozet.
                result.validation.trace_issues = check_traceability(system, result.threats, result.requirements, result.tests)
                result.summary = build_summary(result)
        except StageError as exc:
            # Bir asama tum denemelere ragmen gecerli cikti uretemedi: hatayi kaydet, cokme.
            result.status = AnalysisStatus.FAILED
            result.failed_stage = exc.stage
            result.error = exc.message
        finally:
            # Basarili da olsa basarisiz da olsa istatistikleri yaz.
            result.stats.duration_seconds = round(time.monotonic() - started, 2)
            result.stats.input_tokens = usage.input_tokens
            result.stats.output_tokens = usage.output_tokens
            result.stats.calls = usage.calls
            result.stats.retries = usage.retries

        return result

    def _threats(self, system: SystemModel, usage: Usage, result: AnalysisResult) -> None:
        """Asama 2: tehditleri uretir, referanslari dogrular, riski hesaplar ve sonucu `result` icine yazar."""
        # Kural tabaninin zorunlu tuttugu tum (bilesen, STRIDE kategorisi) ciftleri.
        pairs = expected_pairs(system)
        known = {c.id for c in system.components}  # gecerli bilesen kimlikleri

        def references(generation: ThreatGeneration) -> list[str]:
            """Zorunlu kontrol: model var olmayan bir bilesen kimligi kullanmasin."""
            errors = [f"Bilinmeyen bileşen kimliği: {t.component_id}" for t in generation.threats if t.component_id not in known]
            errors += [f"not_applicable içinde bilinmeyen bileşen: {n.component_id}" for n in generation.not_applicable if n.component_id not in known]
            return errors

        def first_pass(generation: ThreatGeneration) -> list[str]:
            """Parcalanmamis (tek cagrilik) durumda ek olarak en az bir tehdit yazilmasini da iste."""
            errors = references(generation)
            if not generation.threats:
                errors.append("En az bir tehdit üretilmeli")
            return errors

        def shard_task(shard_pairs: list[tuple[str, Stride]]):
            """Bir cift parcasi icin, paralel calistirilabilecek bir gorev (fonksiyon) uretir."""
            shard_components = {cid for cid, _ in shard_pairs}

            def task(local: Usage) -> ThreatGeneration:
                generation = self._generate(
                    local,
                    STAGE_THREATS,
                    prompts.threats(system, shard_pairs),
                    ThreatGeneration,
                    # Tum bilesenleri kapsayan tek parcaysa "en az bir tehdit" sarti da aranir.
                    hard=first_pass if len(shard_components) == len(known) else references,
                )
                if len(shard_components) == len(known):
                    return generation
                # Parca, yalnizca kendi bilesenleri icin yazmali; baska parcanin alanina tasanlari at.
                return ThreatGeneration(
                    threats=[t for t in generation.threats if t.component_id in shard_components],
                    not_applicable=[n for n in generation.not_applicable if n.component_id in shard_components],
                )

            return task

        # Parcalari paralel calistir ve sonuclari birlestir.
        generations = self._gather(usage, [shard_task(shard) for shard in _pair_shards(pairs)])
        drafts = [t for g in generations for t in g.threats]
        if not drafts:
            raise StageError(STAGE_THREATS, "En az bir tehdit üretilmeli")
        not_applicable = [n for g in generations for n in g.not_applicable]

        # Hala karsilanmamis cift kaldiysa, yalnizca onlar icin tek bir ek cagri yap (ikinci gecis).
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
                # Ikinci gecis basarisiz olursa analiz durmaz; kalan bosluklar raporlanir.
                pass
            missing = _uncovered(pairs, drafts, not_applicable)

        # Tehditleri bilesen sirasina gore diz (rapor duzenli gorunsun, kimlikler deterministik olsun).
        order = {c.id: index for index, c in enumerate(system.components)}
        drafts.sort(key=lambda d: order[d.component_id])

        threats = []
        for index, draft in enumerate(drafts, start=1):
            # Kimligi kod verir: T-01, T-02, ...
            threat_id = f"T-{index:02d}"
            # CWE numaralarini resmi listeyle dogrula; olmayanlari cikar ve "reddedilenler"e yaz.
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
                    # Risk modele sorulmaz; olasilik ve etkiden matrisle hesaplanir.
                    risk=risk_from(draft.likelihood, draft.impact),
                )
            )

        result.threats = threats
        result.validation.not_applicable = not_applicable
        result.validation.coverage_gaps = [CoverageGap(component_id=cid, stride=stride) for cid, stride in missing]

    def _requirements(self, system: SystemModel, usage: Usage, result: AnalysisResult) -> None:
        """Asama 3: her tehdit icin gereksinim uretir ve ASVS maddesine esler."""
        threat_ids = [t.id for t in result.threats]
        known = set(threat_ids)

        def hard(generation: RequirementGeneration) -> list[str]:
            """Zorunlu kontrol (tek cagrilik durum): bilinmeyen tehdit kimligi olmasin, her tehdidin gereksinimi olsun."""
            errors = [f"Bilinmeyen tehdit kimliği: {r.threat_id}" for r in generation.requirements if r.threat_id not in known]
            covered = {r.threat_id for r in generation.requirements}
            errors += [f"{tid} için gereksinim yazılmadı" for tid in threat_ids if tid not in covered]
            return errors

        def soft(generation: RequirementGeneration) -> list[str]:
            """Tercihli kontrol: ASVS numaralari resmi listede olsun. Degilse model, dogru maddelerin
            listesiyle uyarilir; duzelmezse numara asagida silinir (analiz yine de devam eder)."""
            errors = []
            for requirement in generation.requirements:
                if requirement.asvs_id and self.kb.find_asvs(requirement.asvs_id) is None:
                    errors.append(self._asvs_hint(requirement.asvs_id))
            return errors

        def shard_task(shard: list[Threat]):
            """Bir tehdit parcasi icin paralel calisacak gorev uretir."""
            shard_ids = [t.id for t in shard]

            def shard_hard(generation: RequirementGeneration) -> list[str]:
                """Parca icin zorunlu kontrol: yalnizca bu parcanin tehditleri icin ve hepsi icin gereksinim yazilmali."""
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

        # Parca sonuclarini birlestirip tehdit sirasina gore diz; boylece G-01, G-02... sirasi tehdit sirasini izler.
        order = {tid: index for index, tid in enumerate(threat_ids)}
        drafts = sorted((r for g in generations for r in g.requirements), key=lambda r: order[r.threat_id])

        requirements = []
        for index, draft in enumerate(drafts, start=1):
            requirement_id = f"G-{index:02d}"  # kimligi kod verir
            # ASVS numarasini resmi listede ara; bulunursa resmi metni de al.
            entry = self.kb.find_asvs(draft.asvs_id) if draft.asvs_id else None
            if draft.asvs_id and entry is None:
                # Model bir numara yazmis ama listede yok: sonuctan cikar ve raporla.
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
        """Gecersiz ASVS numarasi icin modele gosterilecek duzeltme ipucu: ayni bolumdeki gercek maddeler."""
        parts = normalize_asvs_id(value).split(".")
        section_id = ".".join(parts[:2])  # "8.9.9" -> "8.9"
        options = self.kb.asvs_in_section(section_id)[:20]
        if options:
            listing = "; ".join(f"{e.id}: {e.text[:120]}" for e in options)
            return f"{value} ASVS 5.0 listesinde yok. {section_id} bölümündeki geçerli maddeler: {listing}"
        return f"{value} ASVS 5.0 listesinde yok ve {section_id} diye bir bölüm yok. Verilen bölüm listesinden seç veya null yaz."

    def _tests(self, usage: Usage, result: AnalysisResult) -> None:
        """Asama 4: her gereksinim icin Gherkin biciminde test senaryosu uretir."""
        requirement_ids = [r.id for r in result.requirements]
        known = set(requirement_ids)

        def hard(generation: SecurityTestGeneration) -> list[str]:
            """Zorunlu kontrol (tek cagrilik durum): bilinmeyen gereksinim kimligi olmasin, her gereksinimin testi olsun."""
            errors = [f"Bilinmeyen gereksinim kimliği: {t.requirement_id}" for t in generation.test_cases if t.requirement_id not in known]
            covered = {t.requirement_id for t in generation.test_cases}
            errors += [f"{rid} için test senaryosu yazılmadı" for rid in requirement_ids if rid not in covered]
            return errors

        def shard_task(shard: list[Requirement]):
            """Bir gereksinim parcasi icin paralel calisacak gorev uretir."""
            shard_ids = {r.id for r in shard}

            def shard_hard(generation: SecurityTestGeneration) -> list[str]:
                """Parca icin zorunlu kontrol: yalnizca bu parcanin gereksinimleri icin ve hepsi icin test yazilmali."""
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

        # Testin bagli oldugu tehdit, gereksinimin tehdit kimliginden bulunur (modelden istenmez).
        threat_of = {r.id: r.threat_id for r in result.requirements}
        order = {rid: index for index, rid in enumerate(requirement_ids)}
        drafts = sorted((t for g in generations for t in g.test_cases), key=lambda t: order[t.requirement_id])
        result.tests = [
            SecurityTest(**draft.model_dump(), id=f"TC-{index:02d}", threat_id=threat_of[draft.requirement_id])
            for index, draft in enumerate(drafts, start=1)
        ]
