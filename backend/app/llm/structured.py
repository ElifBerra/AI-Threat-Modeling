"""Yapilandirilmis (semaya uygun) cikti uretimi.

Dil modelleri her zaman kurallara uyan JSON yazmaz. `generate()` su donguyu yonetir:
  1. Modele istemi gonder.
  2. Cevaptan JSON'u cikar ve Pydantic semasiyla dogrula.
  3. Ek kontrolleri (hard/soft check) calistir.
  4. Hata varsa hatalari modele goster, "duzelt" de ve tekrar dene (en fazla max_retries kez).
Her asama (sistem cikarimi, tehdit, gereksinim, test) bu fonksiyonu kullanir.
"""

import json
from dataclasses import dataclass
from typing import Callable, TypeVar

from pydantic import BaseModel, ValidationError

from app.llm.client import LLMClient

# T: "BaseModel'den tureyen herhangi bir sema sinifi". Fonksiyonun hangi semayi istersen
# onun ornegini dondurdugunu belirtmek icin kullanilan tur degiskeni.
T = TypeVar("T", bound=BaseModel)
# Check: sonucu alip hata mesajlari listesi donduren kontrol fonksiyonu (liste bossa sorun yok).
Check = Callable[[T], list[str]]

# Modele geri gonderilen hata metninin en fazla uzunlugu (istem sismesin diye).
MAX_ERROR_LENGTH = 3000


class StageError(Exception):
    """Bir asama, tum yeniden denemelere ragmen gecerli cikti uretemedi."""

    def __init__(self, stage: str, message: str):
        super().__init__(f"{stage}: {message}")
        self.stage = stage  # hangi asama (or. "tehdit uretimi")
        self.message = message  # neden basarisiz oldugu


@dataclass
class Usage:
    """Bir analiz boyunca model kullanim sayaci (token, cagri, yeniden deneme)."""

    input_tokens: int = 0
    output_tokens: int = 0
    calls: int = 0
    retries: int = 0

    def merge(self, other: "Usage") -> None:
        """Baska bir sayaci buna ekler. Paralel parcalar kendi sayaclarini kullanir, is bitince toplanir."""
        self.input_tokens += other.input_tokens
        self.output_tokens += other.output_tokens
        self.calls += other.calls
        self.retries += other.retries


def extract_json(text: str) -> object:
    """Model cevabindan JSON nesnesini cikarir. Model bazen JSON'u ```json citleri veya
    aciklama cumleleriyle sarar; ilk "{" ile son "}" arasini alarak bunlari tolere ederiz."""
    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end <= start:
        raise ValueError("Cevapta JSON nesnesi bulunamadı")
    return json.loads(text[start : end + 1])


def _format_errors(errors: list[str]) -> str:
    """Hata listesini "- hata" satirlarina cevirir ve cok uzunsa keser."""
    joined = "\n".join(f"- {e}" for e in errors)
    return joined[:MAX_ERROR_LENGTH]


def generate(
    client: LLMClient,
    usage: Usage,
    stage: str,
    system: str,
    prompt: str,
    schema: type[T],
    hard_check: Check | None = None,
    soft_check: Check | None = None,
    max_retries: int = 2,
) -> T:
    """Modelden `schema` semasina uyan bir sonuc uretir.

    Parametreler:
      client      -- modelle konusan istemci (gercek, demo veya sahte)
      usage       -- token/cagri sayaci; bu fonksiyon icine ekleme yapar
      stage       -- asamanin adi (hata mesajlarinda gorunur)
      system      -- modelin rolunu anlatan sabit talimat
      prompt      -- bu asamaya ozel istem
      schema      -- cevabin uymasi gereken Pydantic sinifi
      hard_check  -- ZORUNLU kontrol: hata donerse sonuc kabul edilmez. Tum denemelerde gecmezse StageError.
      soft_check  -- TERCIHLI kontrol: hata donerse model duzeltmeye cagrilir, ama sonuna kadar
                     duzelmezse son gecerli sonuc yine de kabul edilir (or. supheli ASVS numarasi).
      max_retries -- ilk denemeden sonra en fazla kac kez yeniden sorulacagi
    """
    messages: list[dict] = [{"role": "user", "content": prompt}]
    errors: list[str] = []
    accepted: T | None = None  # hard kontrolu gecen en son sonuc

    for attempt in range(max_retries + 1):
        response = client.complete(system, messages)
        usage.calls += 1
        usage.input_tokens += response.input_tokens
        usage.output_tokens += response.output_tokens
        if attempt > 0:
            usage.retries += 1

        accepted = None
        try:
            # JSON'u cikar ve semaya gore dogrula (tur, zorunlu alan, kimlik bicimi vb.).
            result = schema.model_validate(extract_json(response.text))
        except (ValueError, ValidationError) as exc:
            errors = [str(exc)]
        else:
            # Sema gecti; simdi asamaya ozel kontroller.
            errors = hard_check(result) if hard_check else []
            if not errors:
                accepted = result  # hard kontrolu gecti, yedek olarak sakla
                errors = soft_check(result) if soft_check else []
                if not errors:
                    return result  # her sey temiz

        # Hata var: onceki cevabi ve hatalari konusmaya ekleyip modelden duzeltmesini iste.
        messages.append({"role": "assistant", "content": response.text})
        messages.append(
            {
                "role": "user",
                "content": "Önceki cevabın kurallara uymuyor. Hatalar:\n"
                f"{_format_errors(errors)}\n\n"
                "Hataları düzelterek cevabın tamamını yeniden yaz. Yalnızca JSON döndür.",
            }
        )

    # Denemeler bitti. Yalnizca soft kontrol takildiysa son gecerli sonucu kabul et.
    if accepted is not None:
        return accepted
    # Sema veya hard kontrol duzelmedi: asama basarisiz.
    raise StageError(stage, _format_errors(errors))
