"""Guvenlik test senaryosu semalari (Gherkin: Given / When / Then)."""

from pydantic import BaseModel, Field

# Gherkin anahtar kelimelerinin Turkce karsiliklari. (alan adi, ekranda gorunen anahtar kelime)
GHERKIN_KEYWORDS = (("given", "Diyelim ki"), ("when", "Eğer ki"), ("then", "O zaman"))


class SecurityTestDraft(BaseModel):
    """Modelin yazdigi taslak test senaryosu."""

    requirement_id: str  # hangi gereksinimi dogruluyor (G-xx)
    title: str = Field(min_length=1)  # kisa senaryo adi
    objective: str = Field(min_length=1)  # testin amaci (bir cumle)
    given: list[str] = Field(min_length=1)  # on kosullar
    when: list[str] = Field(min_length=1)  # test adimlari
    then: list[str] = Field(min_length=1)  # beklenen guvenli davranis
    risk_checked: str = Field(min_length=1)  # testin kontrol ettigi risk


class SecurityTestGeneration(BaseModel):
    """Test asamasinda modelin dondurdugu JSON'un kabi."""

    test_cases: list[SecurityTestDraft] = Field(min_length=1)


class SecurityTest(SecurityTestDraft):
    """Son hal: kimlik (TC-01) ve bagli oldugu tehdit (gereksinimden turetilir) eklenmistir."""

    id: str = Field(pattern=r"^TC-\d{2,}$")
    threat_id: str

    def gherkin(self) -> str:
        """Testi okunur Gherkin metnine cevirir. Her bolumun ilk adimi anahtar kelimeyle,
        sonrakiler "Ve" ile baslar:  Diyelim ki ... / Ve ... / Eger ki ... / O zaman ..."""
        lines = [f"Senaryo: {self.title}"]
        for field, keyword in GHERKIN_KEYWORDS:
            for index, step in enumerate(getattr(self, field)):
                lines.append(f"  {keyword if index == 0 else 'Ve'} {step}")
        return "\n".join(lines)
