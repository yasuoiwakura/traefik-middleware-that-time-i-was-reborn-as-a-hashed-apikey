# Plugin-Catalog-Prüfung

TODO-Liste und Prüfanleitung für die Aufnahme dieses Plugins in den
[Traefik Plugin Catalog](https://plugins.traefik.io/plugins).

## TODO

- [ ] **Prüfen, ob das Plugin inzwischen im Traefik Plugin Catalog gelistet ist.**
- [ ] Nach erfolgreicher Listung: Beispielkonfigurationen und Dokumentation von
      `localPlugins` auf `experimental.plugins` umstellen, wo der Katalog genutzt
      werden soll. Bis dahin bleibt der lokale Source-Mount nötig.

## Aktueller Stand

Stand: 2026-12-19 – **nicht gelistet**.

- Der Katalog unter <https://plugins.traefik.io/plugins> führt das Plugin nicht.
- Die Plugin-Detailseite für
  `github.com/yasuoiwakura/traefik-middleware-that-time-i-was-reborn-as-a-hashed-apikey`
  liefert keinen Eintrag.
- Traefik meldet beim Laden über `experimental.plugins` `Unknown plugin` (404).

## Wie man es prüft

Der Check ist als Kommentar in [`traefik.yml`](traefik.yml) dokumentiert:
Meldet Traefik `Unknown plugin`, ist das Plugin noch nicht im Katalog; dann
fehlt der Katalogeintrag noch (oder das Topic wurde noch nicht vom nächsten
Catalog-Poll verarbeitet).

### 1. Über Traefik

Die statische Konfiguration aus [`traefik.yml`](traefik.yml) verwenden
(`experimental.plugins` mit `moduleName` und `version: v0.1.6`) und Traefik
starten. In den Traefik-Logs prüfen, ob das Plugin heruntergeladen und geladen
wird oder ob `Unknown plugin` erscheint.

### 2. Über den Plugin Catalog

<https://plugins.traefik.io/plugins> öffnen und nach `hashedapikey`,
`Hashed API Key` oder dem Modulpfad suchen. Alternativ die Plugin-URL aufrufen:

```text
https://plugins.traefik.io/plugins/github.com/yasuoiwakura/traefik-middleware-that-time-i-was-reborn-as-a-hashed-apikey
```

## Voraussetzungen (erfüllt)

Die automatische Katalog-Aufnahme erfolgt per GitHub-Poll; es gibt keinen
manuellen Antrag. Derzeit erfüllt:

- [x] Öffentliches GitHub-Repository, kein Fork
- [x] GitHub-Topic `traefik-plugin` gesetzt
- [x] `.traefik.yml` mit gültigem `testData` vorhanden
- [x] `go.mod` vorhanden
- [x] Git-Tag `v0.1.6` vorhanden
- [x] Kein Katalog-Validierungsissue im Repository

## Bis zur Listung

Weiterhin den Quellcode lokal bereitstellen und `experimental.localPlugins`
statt `experimental.plugins` verwenden; siehe
[README.md, „Local plugin mode (without the Plugin Catalog)"](README.md#local-plugin-mode-without-the-plugin-catalog)
und [`test/traefik/traefik.yml`](test/traefik/traefik.yml).
