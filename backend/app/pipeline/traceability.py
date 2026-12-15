"""İzlenebilirlik kontrolü: bileşen -> tehdit -> gereksinim -> test zincirinde kopukluk var mı?

Bu kontrol modele sorulmadan, tamamen kodla yapılır. Amaç, "her tehdidin bir gereksinimi ve bir
testi var mı, hiçbir kayıt var olmayan bir kimliğe bağlı mı" sorusunu kanıtlamaktır.
"""

from app.schemas import Requirement, SecurityTest, SystemModel, Threat, TraceIssue


def check_traceability(
    system: SystemModel,
    threats: list[Threat],
    requirements: list[Requirement],
    tests: list[SecurityTest],
) -> list[TraceIssue]:
    """Zincirdeki sorunların listesini döndürür (liste boşsa zincir sağlamdır)."""
    issues: list[TraceIssue] = []
    # Hızlı arama için kimlik kümeleri.
    component_ids = {c.id for c in system.components}
    threat_ids = {t.id for t in threats}
    requirement_ids = {r.id for r in requirements}

    # 1) Kopuk referanslar: bir kayıt, var olmayan bir kayda bağlı mı?
    for threat in threats:
        if threat.component_id not in component_ids:
            issues.append(TraceIssue(kind="broken_reference", ref=threat.id, message=f"{threat.id} bilinmeyen bileşene bağlı: {threat.component_id}"))

    for requirement in requirements:
        if requirement.threat_id not in threat_ids:
            issues.append(TraceIssue(kind="broken_reference", ref=requirement.id, message=f"{requirement.id} bilinmeyen tehdide bağlı: {requirement.threat_id}"))

    for test in tests:
        if test.requirement_id not in requirement_ids:
            issues.append(TraceIssue(kind="broken_reference", ref=test.id, message=f"{test.id} bilinmeyen gereksinime bağlı: {test.requirement_id}"))
        if test.threat_id not in threat_ids:
            issues.append(TraceIssue(kind="broken_reference", ref=test.id, message=f"{test.id} bilinmeyen tehdide bağlı: {test.threat_id}"))

    # 2) Eksik halkalar: hangi tehdit/gereksinimin devamı yok?
    covered_threats = {r.threat_id for r in requirements}  # en az bir gereksinimi olan tehditler
    tested_requirements = {t.requirement_id for t in tests}  # en az bir testi olan gereksinimler
    tested_threats = {t.threat_id for t in tests}  # en az bir testi olan tehditler

    for threat in threats:
        if threat.id not in covered_threats:
            issues.append(TraceIssue(kind="threat_without_requirement", ref=threat.id, message=f"{threat.id} için gereksinim yok"))
        if threat.id not in tested_threats:
            issues.append(TraceIssue(kind="threat_without_test", ref=threat.id, message=f"{threat.id} için test senaryosu yok"))

    for requirement in requirements:
        if requirement.id not in tested_requirements:
            issues.append(TraceIssue(kind="requirement_without_test", ref=requirement.id, message=f"{requirement.id} için test senaryosu yok"))

    return issues
