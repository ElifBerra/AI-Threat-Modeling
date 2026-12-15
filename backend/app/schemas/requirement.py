"""Güvenlik gereksinimi şemaları. Her tehdit için bir gereksinim yazılır ve OWASP ASVS 5.0 maddesine eşlenir."""

from pydantic import BaseModel, Field


class RequirementDraft(BaseModel):
    """Modelin yazdığı taslak gereksinim."""

    threat_id: str  # hangi tehdidi karşılıyor (T-xx)
    asvs_id: str | None = None  # eşlendiği ASVS maddesi, ör. "8.2.2" (emin değilse boş)
    text: str = Field(min_length=1)  # "... olmalıdır" biçiminde tek cümlelik gereksinim


class RequirementGeneration(BaseModel):
    """Gereksinim aşamasında modelin döndürdüğü JSON'un kabı (en az bir gereksinim şart)."""

    requirements: list[RequirementDraft] = Field(min_length=1)


class Requirement(RequirementDraft):
    """Son hal: kod kimlik (G-01) verir ve ASVS maddesinin resmî metnini (varsa) ekler."""

    id: str = Field(pattern=r"^G-\d{2,}$")
    asvs_text: str | None = None  # resmî ASVS madde metni (asvs.csv'den gelir, modelden değil)
