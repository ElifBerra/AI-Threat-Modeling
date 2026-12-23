"""STRIDE kural tabani: hangi bilesen turunde hangi tehdit kategorileri mutlaka incelenmeli?

Bu dosya projedeki "kural tabanli" mantigin merkezidir. Modele "istedigin tehdidi yaz" demek
yerine, kurallarin zorunlu kildigi her (bilesen, kategori) cifti icin model ya somut bir tehdit
yazar ya da gerekcesiyle "uygulanamaz" der. Kurallarin istedigi bir cift sessizce atlanirsa
pipeline bunu tespit eder ve raporda "kapsam boslugu" olarak gosterir.
"""

from app.schemas import ComponentType, Stride, SystemModel

# Kisa adlar: kural tablosunu tek satirda okunur yazabilmek icin.
S, T, R, I, D, E = (
    Stride.SPOOFING,
    Stride.TAMPERING,
    Stride.REPUDIATION,
    Stride.INFORMATION_DISCLOSURE,
    Stride.DENIAL_OF_SERVICE,
    Stride.ELEVATION_OF_PRIVILEGE,
)

# Bilesen turu -> o turde zorunlu incelenecek STRIDE kategorileri.
STRIDE_RULES: dict[ComponentType, tuple[Stride, ...]] = {
    # Kullanici: kimligine burunulebilir, yaptigini inkar edebilir. Saldiriya ugrayan bir sunucu degildir.
    ComponentType.ACTOR: (S, R),
    # Dis servis: taklit edilebilir, islemler inkar edilebilir, ona giden veri sizabilir.
    ComponentType.EXTERNAL_SERVICE: (S, R, I),
    # Arayuz: istemci kodu kurcalanabilir, veri tarayicida aciga cikabilir, arayuz gizlemesine guvenilirse yetki yukselir.
    ComponentType.FRONTEND: (S, T, I, E),
    # API, servis ve kimlik saglayici is mantigini/kimlik dogrulamayi tasir: alti kategori de gecerli.
    ComponentType.API: (S, T, R, I, D, E),
    ComponentType.SERVICE: (S, T, R, I, D, E),
    ComponentType.AUTH_PROVIDER: (S, T, R, I, D, E),
    # Veritabani ve dosya deposu kimlik dogrulamasi yapmaz (S ve E yok); veri degisebilir, izlenemeyebilir,
    # sizabilir, kullanilamaz hale gelebilir.
    ComponentType.DATABASE: (T, R, I, D),
    ComponentType.FILE_STORAGE: (T, R, I, D),
    # Mesaj kuyrugu: mesajlar degistirilebilir, okunabilir, kuyruk tasirilabilir.
    ComponentType.MESSAGE_QUEUE: (T, I, D),
}


def expected_pairs(system: SystemModel) -> list[tuple[str, Stride]]:
    """Sistemdeki her bilesen icin kurallarca zorunlu tum (bilesen kimligi, kategori) ciftlerini listeler.
    Ornek: bir API (C-03) icin 6, bir veritabani (C-04) icin 4 cift uretir."""
    return [(c.id, category) for c in system.components for category in STRIDE_RULES[c.type]]
