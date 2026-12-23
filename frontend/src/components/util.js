// Ortak yardimci fonksiyonlar.
// componentNames: bilesen kimligini (C-01) bilesen adina eslestiren bir sozluk kurar.
export const componentNames = (system) => Object.fromEntries(system.components.map((c) => [c.id, c.name]))

// cweUrl: CWE numarasindan resmi MITRE sayfasinin adresini uretir.
export const cweUrl = (cwe) => `https://cwe.mitre.org/data/definitions/${cwe.replace('CWE-', '')}.html`
