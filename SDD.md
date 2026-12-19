# SDD – Hashed API Key Middleware

Dieses Dokument ist die verbindliche Spezifikation für dieses Projekt.
Jeder Agent muss es vor Änderungen lesen und sich daran halten.

## 1. Zweck

Das Projekt ist ein Traefik-Middleware-Plugin in Go. Es authentifiziert statische
API-Keys, indem es den eingehenden Header-Wert per SHA-256 hasht und mit
konfigurierten Hashes vergleicht. Klartext-Keys werden weder in der
Konfiguration noch in Logs oder Fehlerantworten gespeichert.

## 2. Architektur

- `apikey.go` – gesamte Middleware (Paket `hashedapikey`)
- `apikey_test.go` – Unit-Tests
- `.traefik.yml` – Plugin-Metadaten für Traefik
- `traefik.yml`, `dynamic.yml`, `kubernetes.yml` – Beispielkonfigurationen
- `compose.test.yml`, `test/` – Docker-Compose-Smoke-Test mit lokalem Plugin-Mount
- `README.md` – Benutzerdokumentation
- `THIRD_PARTY_NOTICES.md`, `LICENSE` – Lizenzhinweise

Externe Go-Abhängigkeiten sind nicht erlaubt (`go.mod` bleibt dependency-frei).

## 3. Verhalten

1. Der konfigurierte Header wird gelesen; Header-Namen sind case-insensitiv.
2. Der Request wird mit `401 Unauthorized` und generischem Body abgelehnt, wenn:
   - der Header fehlt, leer ist oder mehrfach vorkommt,
   - der Wert länger als 512 Bytes ist,
   - kein konfigurierter Hash passt.
3. Sonst wird `SHA-256(key)` berechnet und mit allen konfigurierten Digests
   über `crypto/subtle.ConstantTimeCompare` verglichen (alle Einträge werden
   geprüft, kein Early Exit).
4. Bei Treffer wird der Request unverändert an den nächsten Handler
   weitergeleitet; der Header bleibt erhalten.
5. Bei `debug: true` wird nur bei einem unbekannten, nicht-leeren und nicht zu
   langen Key der Hash geloggt. Der Klartext-Key wird nie geloggt.
6. Bei `debugResponse: true` wird nur im selben Fall zusätzlich der Response-
   Header `X-API-Key-SHA256` mit dem Wert `sha256:<64 Hex-Zeichen>` gesetzt.
   Der Body bleibt der generische `401`-Fehler. Fehlt der konfigurierte Header
   vollständig, wird bei `debugResponse: true` stattdessen
   `WWW-Authenticate: ApiKey header="<headerName>"` gesetzt (mit dem
   konfigurierten Header-Namen, z. B. `X-API-Key`), ohne Hash-Header und ohne
   Log. Bei leerem, mehrfachem, übergroßem oder unbekanntem Key wird dieser
   Challenge-Header nicht gesetzt.

## 4. Konfiguration

| Feld | Typ | Default | Regel |
| :--- | :--- | :--- | :--- |
| `headerName` | string | `X-API-Key` | Gültiger HTTP-Token; leer/Whitespace fällt auf Default zurück |
| `keys` | []string | – | Pflicht, mindestens ein Eintrag; Format `sha256:<64 Hex-Zeichen>` |
| `debug` | bool | `false` | Nur für Onboarding, nicht für Produktion |
| `debugResponse` | bool | `false` | Hash unbekannter Keys im Header `X-API-Key-SHA256`; bei fehlendem Header `WWW-Authenticate: ApiKey header="<headerName>"`; nur für Onboarding |

- Präfix muss exakt kleingeschrieben `sha256:` sein.
- Hex-Zeichen dürfen groß oder klein sein.
- Ungültige Konfiguration führt in `New` zu einem Fehler (Fail-Fast).
- Fehlermeldungen dürfen keine Klartext-Keys enthalten.

## 5. Sicherheitsinvarianten

- Keine Klartext-Keys in Konfiguration, Logs, Fehlermeldungen oder Responses.
- Alle Ablehnungen liefern denselben generischen `401`-Body. Nur bei
  `debugResponse: true` wird bei unbekanntem Key zusätzlich der Hash-Header
  gesetzt; er enthält den Hash des vom Client gesendeten Keys, nie einen
  konfigurierten Hash oder Klartext-Key. Bei fehlendem Header und
  `debugResponse: true` wird nur der konfigurierte Header-Name im
  `WWW-Authenticate`-Challenge genannt.
- SHA-256 dient nur als Verifier für zufällige, hoch-entropische Keys.
- TLS, Rate-Limiting, Key-Rotation und Replay-Schutz liegen außerhalb der
  Middleware (siehe `README.md`).

## 6. Qualität

- `go test -race ./...`, `go vet ./...` und `gofmt -l .` müssen sauber sein.
- Der Plugin-Code muss von Yaegi interpretierbar bleiben: `log.Default()`
  nicht an ein `*log.Logger`-Feld zuweisen (stattdessen `log.Printf`), und
  tagless `switch` mit Multi-Case-Ausdrücken vermeiden (einfache `if` nutzen).
- Der Docker-Compose-Smoke-Test (`compose.test.yml`, `test/`) muss bei
  Plugin-/Konfigurationsänderungen mitgepflegt werden und alle vier
  Kombinationen von `debug`/`debugResponse` inklusive Header- und
  Log-Präsenz/-Abwesenheit, `WWW-Authenticate`-Challenge bei fehlendem Header
  sowie Klartext-Leak-Freiheit prüfen.
- Verhalten nur zusammen mit passenden Tests ändern.
- Dokumentation (`README.md`) bei Verhaltens- oder Konfigurationsänderungen
  aktualisieren.
- Keine neuen Abhängigkeiten ohne ausdrückliche Freigabe.

## 7. Verbindliche Agentenregeln

- Dieses SDD vor jeder Aufgabe lesen.
- **Keine Git-Schreibbefehle** (z. B. `commit`, `push`, `tag`, `checkout`,
  `reset`, `branch -d`) ohne ausdrückliche Aufforderung.
- **Keine Dateioperationen und kein Lesen außerhalb des Projektverzeichnisses**
  ohne ausdrückliche Aufforderung.
- Änderungen bleiben minimal und passen sich an bestehenden Stil an.
