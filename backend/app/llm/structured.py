"""Yapılandırılmış (şemaya uygun) çıktı üretimi.

Dil modelleri her zaman kurallara uyan JSON yazmaz. `generate()` şu döngüyü yönetir:
  1. Modele istemi gönder.
  2. Cevaptan JSON'u çıkar ve Pydantic şemasıyla doğrula.
  3. Ek kontrolleri (hard/soft check) çalıştır.
  4. Hata varsa hataları modele göster, "düzelt" de ve tekrar dene (en fazla max_retries kez).
Her aşama (sistem çıkarımı, tehdit, gereksinim, test) bu fonksiyonu kullanır.
"""

import json
from dataclasses import dataclass
from typing import Callable, TypeVar

from pydantic import BaseModel, ValidationError

from app.llm.client import LLMClient

# T: "BaseModel'den türeyen herhangi bir şema sınıfı". Fonksiyonun hangi şemayı istersen
# onun örneğini döndürdüğünü belirtmek için kullanılan tür değişkeni.
T = TypeVar("T", bound=BaseModel)
# Check: sonucu alıp hata mesajları listesi döndüren kontrol fonksiyonu (liste boşsa sorun yok).
Check = Callable[[T], list[str]]

# Modele geri gönderilen hata metninin en fazla uzunluğu (istem şişmesin diye).
MAX_ERROR_LENGTH = 3000


class StageError(Exception):
    """Bir aşama, tüm yeniden denemelere rağmen geçerli çıktı üretemedi."""

    def __init__(self, stage: str, message: str):
        super().__init__(f"{stage}: {message}")
        self.stage = stage  # hangi aşama (ör. "tehdit üretimi")
        self.message = message  # neden başarısız olduğu


@dataclass
class Usage:
    """Bir analiz boyunca model kullanım sayacı (token, çağrı, yeniden deneme)."""

    input_tokens: int = 0
    output_tokens: int = 0
    calls: int = 0
    retries: int = 0

    def merge(self, other: "Usage") -> None:
        """Başka bir sayacı buna ekler. Paralel parçalar kendi sayaçlarını kullanır, iş bitince toplanır."""
        self.input_tokens += other.input_tokens
        self.output_tokens += other.output_tokens
        self.calls += other.calls
        self.retries += other.retries


def extract_json(text: str) -> object:
    """Model cevabından JSON nesnesini çıkarır. Model bazen JSON'u ```json çitleri veya
    açıklama cümleleriyle sarar; ilk "{" ile son "}" arasını alarak bunları tolere ederiz."""
    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end <= start:
        raise ValueError("Cevapta JSON nesnesi bulunamadı")
    return json.loads(text[start : end + 1])


def _format_errors(errors: list[str]) -> str:
    """Hata listesini "- hata" satırlarına çevirir ve çok uzunsa keser."""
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
    """Modelden `schema` şemasına uyan bir sonuç üretir.

    Parametreler:
      client      -- modelle konuşan istemci (gerçek, demo veya sahte)
      usage       -- token/çağrı sayacı; bu fonksiyon içine ekleme yapar
      stage       -- aşamanın adı (hata mesajlarında görünür)
      system      -- modelin rolünü anlatan sabit talimat
      prompt      -- bu aşamaya özel istem
      schema      -- cevabın uyması gereken Pydantic sınıfı
      hard_check  -- ZORUNLU kontrol: hata dönerse sonuç kabul edilmez. Tüm denemelerde geçmezse StageError.
      soft_check  -- TERCİHLİ kontrol: hata dönerse model düzeltmeye çağrılır, ama sonuna kadar
                     düzelmezse son geçerli sonuç yine de kabul edilir (ör. şüpheli ASVS numarası).
      max_retries -- ilk denemeden sonra en fazla kaç kez yeniden sorulacağı
    """
    messages: list[dict] = [{"role": "user", "content": prompt}]
    errors: list[str] = []
    accepted: T | None = None  # hard kontrolü geçen en son sonuç

    for attempt in range(max_retries + 1):
        response = client.complete(system, messages)
        usage.calls += 1
        usage.input_tokens += response.input_tokens
        usage.output_tokens += response.output_tokens
        if attempt > 0:
            usage.retries += 1

        accepted = None
        try:
            # JSON'u çıkar ve şemaya göre doğrula (tür, zorunlu alan, kimlik biçimi vb.).
            result = schema.model_validate(extract_json(response.text))
        except (ValueError, ValidationError) as exc:
            errors = [str(exc)]
        else:
            # Şema geçti; şimdi aşamaya özel kontroller.
            errors = hard_check(result) if hard_check else []
            if not errors:
                accepted = result  # hard kontrolü geçti, yedek olarak sakla
                errors = soft_check(result) if soft_check else []
                if not errors:
                    return result  # her şey temiz

        # Hata var: önceki cevabı ve hataları konuşmaya ekleyip modelden düzeltmesini iste.
        messages.append({"role": "assistant", "content": response.text})
        messages.append(
            {
                "role": "user",
                "content": "Önceki cevabın kurallara uymuyor. Hatalar:\n"
                f"{_format_errors(errors)}\n\n"
                "Hataları düzelterek cevabın tamamını yeniden yaz. Yalnızca JSON döndür.",
            }
        )

    # Denemeler bitti. Yalnızca soft kontrol takıldıysa son geçerli sonucu kabul et.
    if accepted is not None:
        return accepted
    # Şema veya hard kontrol düzelmedi: aşama başarısız.
    raise StageError(stage, _format_errors(errors))
