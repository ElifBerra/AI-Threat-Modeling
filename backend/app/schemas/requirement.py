"""Guvenlik gereksinimi semalari. Her tehdit icin bir gereksinim yazilir ve OWASP ASVS 5.0 maddesine eslenir."""

from pydantic import BaseModel, Field


class RequirementDraft(BaseModel):
    """Modelin yazdigi taslak gereksinim."""

    threat_id: str  # hangi tehdidi karsiliyor (T-xx)
    asvs_id: str | None = None  # eslendigi ASVS maddesi, or. "8.2.2" (emin degilse bos)
    text: str = Field(min_length=1)  # "... olmalidir" biciminde tek cumlelik gereksinim


class RequirementGeneration(BaseModel):
    """Gereksinim asamasinda modelin dondurdugu JSON'un kabi (en az bir gereksinim sart)."""

    requirements: list[RequirementDraft] = Field(min_length=1)


class Requirement(RequirementDraft):
    """Son hal: kod kimlik (G-01) verir ve ASVS maddesinin resmi metnini (varsa) ekler."""

    id: str = Field(pattern=r"^G-\d{2,}$")
    asvs_text: str | None = None  # resmi ASVS madde metni (asvs.csv'den gelir, modelden degil)
