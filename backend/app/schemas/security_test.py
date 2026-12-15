"""Güvenlik test senaryosu şemaları (Gherkin: Given / When / Then)."""

from pydantic import BaseModel, Field

# Gherkin anahtar kelimelerinin Türkçe karşılıkları. (alan adı, ekranda görünen anahtar kelime)
GHERKIN_KEYWORDS = (("given", "Diyelim ki"), ("when", "Eğer ki"), ("then", "O zaman"))


class SecurityTestDraft(BaseModel):
    """Modelin yazdığı taslak test senaryosu."""

    requirement_id: str  # hangi gereksinimi doğruluyor (G-xx)
    title: str = Field(min_length=1)  # kısa senaryo adı
    objective: str = Field(min_length=1)  # testin amacı (bir cümle)
    given: list[str] = Field(min_length=1)  # ön koşullar
    when: list[str] = Field(min_length=1)  # test adımları
    then: list[str] = Field(min_length=1)  # beklenen güvenli davranış
    risk_checked: str = Field(min_length=1)  # testin kontrol ettiği risk


class SecurityTestGeneration(BaseModel):
    """Test aşamasında modelin döndürdüğü JSON'un kabı."""

    test_cases: list[SecurityTestDraft] = Field(min_length=1)


class SecurityTest(SecurityTestDraft):
    """Son hal: kimlik (TC-01) ve bağlı olduğu tehdit (gereksinimden türetilir) eklenmiştir."""

    id: str = Field(pattern=r"^TC-\d{2,}$")
    threat_id: str

    def gherkin(self) -> str:
        """Testi okunur Gherkin metnine çevirir. Her bölümün ilk adımı anahtar kelimeyle,
        sonrakiler "Ve" ile başlar:  Diyelim ki ... / Ve ... / Eğer ki ... / O zaman ..."""
        lines = [f"Senaryo: {self.title}"]
        for field, keyword in GHERKIN_KEYWORDS:
            for index, step in enumerate(getattr(self, field)):
                lines.append(f"  {keyword if index == 0 else 'Ve'} {step}")
        return "\n".join(lines)
