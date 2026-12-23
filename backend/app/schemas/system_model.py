"""Sistem modeli semalari: kullanicinin anlattigi yazilim sisteminin yapilandirilmis hali.

Asama 1'de model, duz metni bu semaya uygun bir JSON'a cevirir. Sema, JSON'un hangi alanlara
sahip olmasi gerektigini ve hangi kurallara uyacagini (kimlik bicimi, referanslarin tutarliligi)
belirler. Uymayan cikti reddedilir ve model duzeltmesi icin uyarilir.
"""

from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field, model_validator


class ComponentType(str, Enum):
    """Bir bilesenin turu. STRIDE kural tabani (knowledge/stride_rules.py) bu ture bakarak
    hangi tehdit kategorilerinin zorunlu incelenecegine karar verir."""

    ACTOR = "actor"  # sistemi kullanan kisi veya rol
    FRONTEND = "frontend"  # tarayici/mobil istemci uygulamasi
    API = "api"  # disariya acik REST/GraphQL API
    SERVICE = "service"  # ic servis, arka plan iscisi
    DATABASE = "database"  # veritabani, onbellek
    FILE_STORAGE = "file_storage"  # dosya deposu, nesne depolama
    AUTH_PROVIDER = "auth_provider"  # kimlik saglayici (OAuth/SSO)
    MESSAGE_QUEUE = "message_queue"  # mesaj kuyrugu, olay yolu
    EXTERNAL_SERVICE = "external_service"  # ucuncu taraf servis (odeme, e-posta...)


class Component(BaseModel):
    # pattern: kimlik "C-" ve en az iki rakamdan olusmali (C-01, C-12...).
    id: str = Field(pattern=r"^C-\d{2,}$")
    name: str = Field(min_length=1)
    type: ComponentType
    description: str = ""


class DataFlow(BaseModel):
    """Iki bilesen arasindaki veri hareketi (or. arayuz -> API, JWT ile profil istegi)."""

    id: str = Field(pattern=r"^F-\d{2,}$")
    source: str  # veriyi gonderen bilesenin kimligi (C-xx)
    target: str  # veriyi alan bilesenin kimligi (C-xx)
    data: str = Field(min_length=1)  # tasinan verinin kisa aciklamasi
    protocol: str | None = None  # HTTPS, SQL vb. (bilinmiyorsa bos)


class TrustBoundary(BaseModel):
    """Guven siniri: ayni guven duzeyindeki bilesen grubu (or. "tarayici | sunucu")."""

    name: str = Field(min_length=1)
    component_ids: list[str] = Field(min_length=1)


class SystemModel(BaseModel):
    components: list[Component] = Field(min_length=1)  # en az bir bilesen olmali
    data_flows: list[DataFlow] = Field(default_factory=list)
    trust_boundaries: list[TrustBoundary] = Field(default_factory=list)
    authentication: str | None = None  # kimlik dogrulama yontemi (JWT, oturum cerezi...)

    @model_validator(mode="after")
    def check_references(self) -> "SystemModel":
        """Tum alanlar tek tek gecerli olduktan sonra calisir ve alanlar arasi tutarliligi denetler."""
        ids = [c.id for c in self.components]
        # Ayni kimlik iki kez kullanilmissa (set tekrari atar, uzunluk kuculur) hata ver.
        if len(ids) != len(set(ids)):
            raise ValueError("Bileşen kimlikleri benzersiz olmalı")

        known = set(ids)
        flow_ids = [f.id for f in self.data_flows]
        if len(flow_ids) != len(set(flow_ids)):
            raise ValueError("Veri akışı kimlikleri benzersiz olmalı")

        # Her veri akisinin kaynagi ve hedefi tanimli bir bilesen olmali.
        for flow in self.data_flows:
            for ref in (flow.source, flow.target):
                if ref not in known:
                    raise ValueError(f"{flow.id} bilinmeyen bileşene bağlı: {ref}")

        # Guven sinirlarindaki bilesenler de tanimli olmali.
        for boundary in self.trust_boundaries:
            for ref in boundary.component_ids:
                if ref not in known:
                    raise ValueError(f"'{boundary.name}' güven sınırı bilinmeyen bileşen içeriyor: {ref}")

        return self

    def component(self, component_id: str) -> Component | None:
        """Kimlige gore bileseni bulur (bulunamazsa None). Raporlarda kimlik yerine ad gostermek icin."""
        return next((c for c in self.components if c.id == component_id), None)


class ExtractionResult(BaseModel):
    """Asama 1'in (sistem modeli cikarimi) sonucu. Uc durumdan biridir:
    ok -> sistem anlasildi - needs_info -> eksik bilgi var, soru soruluyor - off_topic -> konu disi."""

    status: Literal["ok", "needs_info", "off_topic"]
    questions: list[str] = Field(default_factory=list)
    system: SystemModel | None = None

    @model_validator(mode="after")
    def check_status(self) -> "ExtractionResult":
        # Durum ile alanlarin uyumunu denetler: "ok" ise sistem bos olamaz, "needs_info" ise soru olmali.
        if self.status == "ok" and self.system is None:
            raise ValueError("status 'ok' ise system alanı dolu olmalı")
        if self.status == "needs_info" and not self.questions:
            raise ValueError("status 'needs_info' ise en az bir soru yazılmalı")
        return self
