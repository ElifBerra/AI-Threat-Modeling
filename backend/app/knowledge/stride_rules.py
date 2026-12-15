"""STRIDE kural tabanı: hangi bileşen türünde hangi tehdit kategorileri mutlaka incelenmeli?

Bu dosya projedeki "kural tabanlı" mantığın merkezidir. Modele "istediğin tehdidi yaz" demek
yerine, kuralların zorunlu kıldığı her (bileşen, kategori) çifti için model ya somut bir tehdit
yazar ya da gerekçesiyle "uygulanamaz" der. Kuralların istediği bir çift sessizce atlanırsa
pipeline bunu tespit eder ve raporda "kapsam boşluğu" olarak gösterir.
"""

from app.schemas import ComponentType, Stride, SystemModel

# Kısa adlar: kural tablosunu tek satırda okunur yazabilmek için.
S, T, R, I, D, E = (
    Stride.SPOOFING,
    Stride.TAMPERING,
    Stride.REPUDIATION,
    Stride.INFORMATION_DISCLOSURE,
    Stride.DENIAL_OF_SERVICE,
    Stride.ELEVATION_OF_PRIVILEGE,
)

# Bileşen türü -> o türde zorunlu incelenecek STRIDE kategorileri.
STRIDE_RULES: dict[ComponentType, tuple[Stride, ...]] = {
    # Kullanıcı: kimliğine bürünülebilir, yaptığını inkâr edebilir. Saldırıya uğrayan bir sunucu değildir.
    ComponentType.ACTOR: (S, R),
    # Dış servis: taklit edilebilir, işlemler inkâr edilebilir, ona giden veri sızabilir.
    ComponentType.EXTERNAL_SERVICE: (S, R, I),
    # Arayüz: istemci kodu kurcalanabilir, veri tarayıcıda açığa çıkabilir, arayüz gizlemesine güvenilirse yetki yükselir.
    ComponentType.FRONTEND: (S, T, I, E),
    # API, servis ve kimlik sağlayıcı iş mantığını/kimlik doğrulamayı taşır: altı kategori de geçerli.
    ComponentType.API: (S, T, R, I, D, E),
    ComponentType.SERVICE: (S, T, R, I, D, E),
    ComponentType.AUTH_PROVIDER: (S, T, R, I, D, E),
    # Veritabanı ve dosya deposu kimlik doğrulaması yapmaz (S ve E yok); veri değişebilir, izlenemeyebilir,
    # sızabilir, kullanılamaz hale gelebilir.
    ComponentType.DATABASE: (T, R, I, D),
    ComponentType.FILE_STORAGE: (T, R, I, D),
    # Mesaj kuyruğu: mesajlar değiştirilebilir, okunabilir, kuyruk taşırılabilir.
    ComponentType.MESSAGE_QUEUE: (T, I, D),
}


def expected_pairs(system: SystemModel) -> list[tuple[str, Stride]]:
    """Sistemdeki her bileşen için kurallarca zorunlu tüm (bileşen kimliği, kategori) çiftlerini listeler.
    Örnek: bir API (C-03) için 6, bir veritabanı (C-04) için 4 çift üretir."""
    return [(c.id, category) for c in system.components for category in STRIDE_RULES[c.type]]
