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
7. Mit `basicAuth: true` wird zusätzlich HTTP Basic Authentication akzeptiert:
   - Enthält der Request einen `Authorization`-Header mit Schema `Basic`
     (Groß-/Kleinschreibung egal), wird er ausschließlich darüber
     authentifiziert; `headerName` bleibt dann unberücksichtigt (Basic hat
     Vorrang, auch bei gleichzeitig gesendetem Key-Header).
   - Der Benutzername ist beliebig und wird ignoriert. Das Passwort ist alles
     nach dem ersten `:` (weitere `:` bleiben erhalten) und wird wie ein
     API-Key behandelt: Base64 strikt dekodiert, nicht leer, höchstens 512
     Bytes, SHA-256-Vergleich wie oben.
   - Treffer: Request wird unverändert weitergeleitet.
   - Unbekanntes Passwort: generischer `401`-Body, `WWW-Authenticate: Basic
     realm="<basicAuthRealm>"` (damit ein Browser die Eingabemaske zeigt) sowie
     die Debug-Optionen für den Passwort-Hash wie oben (`debug` loggt den
     Hash, `debugResponse` setzt `X-API-Key-SHA256`). Benutzername und
     Passwort werden nie geloggt oder in Antworten genannt.
   - `basicAuthResponse` steuert, ob ein fehlgeschlagener Basic-Request die
     Basic-Challenge bekommt. Default ist `true` (auch wenn das Feld
     weggelassen wird): wie oben `WWW-Authenticate: Basic realm="<realm>"` bei
     unbekanntem Passwort und malformen Basic-Credentials. Bei `false` werden
     Basic-Credentials weiterhin akzeptiert und das Passwort als API-Key
     geprüft; gültige Credentials werden unverändert weitergeleitet, aber
     weder unbekanntes Passwort noch malforme Credentials setzen
     `WWW-Authenticate: Basic`. Status `401`, generischer Body, Hash-Header
     und Logs bleiben dabei wie oben (bei unbekanntem Passwort weiterhin
     gemäß `debug`/`debugResponse`; malforme Credentials bleiben still).
     Requests ohne Basic-Request bleiben unverändert, inklusive
     `ApiKey`-Hinweis bei `debugResponse: true` und fehlendem Key-Header.
     Ohne `basicAuth: true` hat der Parameter keine Wirkung.
   - `basicAuthRealm` ist der Text im `realm`-Parameter der Basic-Challenge.
     Default: `The Doors of Durin, Lord of Moria. Speak, friend, and enter.`
     Leer/Whitespace fällt auf den Default zurück; `"` und `\` werden im
     Header als `\"` bzw. `\\` escaped; Steuerzeichen und mehr als 256 Bytes
     führen in `New` zu einem Fehler. Der Realm ändert weder Status, Body,
     Hash-Header noch Logs und erscheint nur in der Basic-Challenge bei
     `basicAuth: true`, `basicAuthResponse: true` und einem tatsächlichen
     Basic-Request (bei Basic-Fehlschlag oder malformen Basic-Credentials).
   - Ungültige Basic-Credentials (kaputtes Base64, fehlender Doppelpunkt,
     leeres oder zu langes Passwort, `Basic` ohne Credentials, zu langer
     `Authorization`-Header > 4096 Bytes, mehr als ein `Authorization`-Header)
     ergeben `401` mit `Basic`-Challenge, wenn `basicAuthResponse: true` ist
     (Default), sonst ohne Challenge; ohne Hash-Header und ohne Log.
   - Kommt kein Basic-Request (kein `Authorization`-Header oder anderes
     Schema), wird der Request exakt wie bei `basicAuth: false` geprüft:
     nur der Key-Header zählt, es wird **nie** eine `Basic`-Challenge gesetzt.
     Fehlen sowohl `Authorization` als auch der konfigurierte Key-Header
     komplett, bleibt es beim normalen Verhalten; bei `debugResponse: true`
     kommt weiterhin `WWW-Authenticate: ApiKey header="<headerName>"`, auch
     wenn `basicAuth: true` ist. Ist `Authorization` mit einem anderen Schema
     vorhanden (z. B. Bearer), gilt dasselbe. Sind Key-Header-Werte vorhanden
     (auch leer, mehrfach oder zu lang), bleibt das normale Key-Verhalten ohne
     Basic-Challenge.
   - Mit `basicAuth: false` (Default) wird `Authorization` komplett ignoriert;
     es wird nie eine `Basic`-Challenge gesetzt.

### 3.1 Verhaltensmatrix

Kompakte Textmatrix für alle Kombinationen. `D` = `debug`, `R` = `debugResponse`,
`B` = `basicAuth`, `Q` = `basicAuthResponse` (Default true), `realm` =
`basicAuthRealm` (escaped), `H+` = gültiger Key-Header, `H-` = unbekannter
Key-Header (einzeln, nicht leer, <= 512 Bytes), `H!` = leerer/mehrfacher/
übergroßer Key-Header, `B+`/`B-`/`B!` = Basic mit gültigem/unbekanntem/malformem
Passwort, `A!` = anderes Schema (z. B. Bearer). Jede Ablehnung hat den Body
`Unauthorized\n`; Status 204 steht für den unveränderten nächsten Handler
(Tests nutzen 204, real dessen Status).

| Request | `B=false` | `B=true` |
| :--- | :--- | :--- |
| `nix` (kein Key, kein Basic/Authorization) | 401; `ApiKey header="X-API-Key"` nur bei `R`; kein Hash/Log | identisch zu `B=false` |
| `A!` (z. B. Bearer, kein Key) | 401; `ApiKey header="X-API-Key"` nur bei `R`; kein Hash/Log | identisch zu `B=false` |
| `H+` (ohne Basic-Header) | 204; kein Challenge/Hash/Log | identisch |
| `H-` (ohne Basic-Header) | 401; kein Challenge; Hash nur bei `R`; Log nur bei `D` | identisch |
| `H!` (ohne Basic-Header) | 401; kein Challenge/Hash/Log | identisch |
| `B+` | wie `nix` (Authorization ignoriert) | 204; kein Challenge/Hash/Log (unabhängig von `Q`) |
| `B-` | wie `nix` | 401; `Basic realm="<realm>"` nur bei `Q=true`; Hash nur bei `R`; Log nur bei `D` |
| `B!` | wie `nix` | 401; `Basic realm="<realm>"` nur bei `Q=true`; kein Hash/Log |
| Basic (beliebig) + Key-Header | nur Key-Header zählt (`H+`/`H-`/`H!`/`nix`) | nur Basic zählt (`B+`/`B-`/`B!`); Key-Header ignoriert |
| `A!` + Key-Header | Key-Header zählt | Key-Header zählt |

Regeln dahinter: `basicAuth` wirkt nur auf Requests mit `Basic`-Schema;
eine Basic-Challenge erscheint nur bei `B=true`, tatsächlichem Basic-Request
(`B-`/`B!`) und `Q=true` (Default). Ist `basicAuthResponse` explizit `false`,
entfällt nur die Basic-Challenge; Status, Hash-Header und Logs bleiben wie in
der Tabelle. Der ApiKey-Hinweis erscheint nur bei `R` und fehlendem
Key-Header, unabhängig von `B`/`Q` (`nix`, `A!`).
`debug`/`debugResponse` wirken nur auf `H-` und `B-`; `H!`/`B!` und `nix`
sind immer still. Die Matrix wird von `TestBehaviourMatrix` für
`basicAuthResponse=true` über alle 8 Kombinationen aus `D`/`R`/`B` geprüft;
der Realm und `basicAuthResponse=false` werden separat getestet.

### 3.1 Verhaltensmatrix

Kompakte Textmatrix für alle Kombinationen. `D` = `debug`, `R` = `debugResponse`,
`B` = `basicAuth`, `realm` = `basicAuthRealm` (escaped), `H+` = gültiger
Key-Header, `H-` = unbekannter Key-Header (einzeln, nicht leer, <= 512 Bytes),
`H!` = leerer/mehrfacher/übergroßer Key-Header, `B+`/`B-`/`B!` = Basic mit
gültigem/unbekanntem/malformem Passwort, `A!` = anderes Schema (z. B. Bearer).
Jede Ablehnung hat den Body `Unauthorized\n`; Status 204 steht für den
unveränderten nächsten Handler (Tests nutzen 204, real dessen Status).

| Request | `B=false` | `B=true` |
| :--- | :--- | :--- |
| `nix` (kein Key, kein Basic) | 401; `ApiKey header="X-API-Key"` nur bei `R`; kein Hash/Log | identisch |
| `A!` (z. B. Bearer) | wie `nix` | wie `nix` |
| `H+` (ohne Basic-Header) | 204; kein Challenge/Hash/Log | identisch |
| `H-` (ohne Basic-Header) | 401; kein Challenge; Hash nur bei `R`; Log nur bei `D` | identisch |
| `H!` (ohne Basic-Header) | 401; kein Challenge/Hash/Log | identisch |
| `B+` | wie `nix` (Authorization ignoriert) | 204; kein Challenge/Hash/Log |
| `B-` | wie `nix` | 401; `Basic realm="<realm>"`; Hash nur bei `R`; Log nur bei `D` |
| `B!` | wie `nix` | 401; `Basic realm="<realm>"`; kein Hash/Log |
| Basic (beliebig) + Key-Header | nur Key-Header zählt (`H+`/`H-`/`H!`/`nix`) | nur Basic zählt (`B+`/`B-`/`B!`); Key-Header ignoriert |
| `A!` + Key-Header | Key-Header zählt | Key-Header zählt |

Regeln dahinter: `basicAuth` wirkt nur auf Requests mit `Basic`-Schema;
`debug`/`debugResponse` wirken nur auf `H-` und `B-` (sowie `R` auf `nix`/
`A!` für den ApiKey-Hinweis); `H!`/`B!` sind immer still (kein Hash, kein Log).
Eine Basic-Challenge erscheint nur bei `B=true` und `B-`/`B!`, ein ApiKey-Hinweis
nur bei `B=false` oder fehlendem/nicht-Basic `Authorization`-Header und `R`.
Die Matrix wird von `TestBehaviourMatrix` über alle 8 Kombinationen aus
`D`/`R`/`B` geprüft; der Realm wird separat getestet.

## 4. Konfiguration

| Feld | Typ | Default | Regel |
| :--- | :--- | :--- | :--- |
| `headerName` | string | `X-API-Key` | Gültiger HTTP-Token; leer/Whitespace fällt auf Default zurück |
| `keys` | []string | – | Pflicht, mindestens ein Eintrag; Format `sha256:<64 Hex-Zeichen>` |
| `debug` | bool | `false` | Nur für Onboarding, nicht für Produktion |
| `debugResponse` | bool | `false` | Hash unbekannter Keys im Header `X-API-Key-SHA256`; bei fehlendem Header `WWW-Authenticate: ApiKey header="<headerName>"`, auch bei `basicAuth: true`; nur für Onboarding |
| `basicAuth` | bool | `false` | Zusätzlich HTTP Basic Auth nur für Requests mit `Authorization: Basic ...`: Benutzername beliebig, Passwort = API-Key; bei Fehlschlag oder malformen Basic-Credentials `WWW-Authenticate: Basic realm="<basicAuthRealm>"` (nur bei `basicAuthResponse: true`); Requests ohne Basic-Schema (auch ohne `Authorization`) behalten das normale Verhalten wie bei `basicAuth: false`, keine Basic-Challenge |
| `basicAuthResponse` | bool | `true` | Nur mit `basicAuth: true` und tatsächlichem Basic-Request: `true`/weggelassen setzt bei Basic-Fehlschlag oder malformen Basic-Credentials `WWW-Authenticate: Basic realm="<basicAuthRealm>"`; `false` akzeptiert/prüft Basic-Credentials weiterhin, unterdrückt aber nur die Basic-Challenge (Status/Body/Hash/Log unverändert, ApiKey-Hinweis unverändert) |
| `basicAuthRealm` | string | `The Doors of Durin, Lord of Moria. Speak, friend, and enter.` | Nur bei `basicAuth: true`, `basicAuthResponse: true` und tatsächlichem Basic-Request; Text im `realm` der Basic-Challenge bei Basic-Fehlschlag; leer/Whitespace = Default, max. 256 Bytes, keine Steuerzeichen, `"`/`\` werden escaped; beeinflusst sonst nichts |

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
  `WWW-Authenticate`-Challenge genannt, auch bei `basicAuth: true`; die
  Basic-Challenge mit dem Realm erscheint nur bei tatsächlichen
  Basic-Requests und nur, wenn `basicAuthResponse` nicht explizit `false`
  ist (Default `true`). Bei `basicAuthResponse: false` werden Basic-Passwörter
  weiterhin geprüft und gültige durchgelassen, aber nie Basic-Challenges
  gesetzt.
- Mit `basicAuth: true` werden Benutzername und Passwort nie geloggt, nie in
  Antwort-Headern oder -Bodies genannt; geloggt/zurückgegeben wird höchstens
  der SHA-256-Hash des Passworts. Basic Auth überträgt Zugangsdaten nur
  Base64-kodiert, setzt also zwingend HTTPS voraus (siehe `README.md`).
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
  sowie Klartext-Leak-Freiheit prüfen. Bei `basicAuth` zusätzlich gültige
  Basic-Credentials mit beliebigem Benutzernamen, unbekanntes/malformed
  Passwort mit `Basic`-Challenge, Vorrang von Basic vor `headerName`,
  unverändertes Verhalten und keine Basic-Challenge ohne Basic-Request
  (auch nicht bei komplett fehlendem `Authorization` und Key-Header) sowie
  Leak-Freiheit von Benutzername, Passwort und `Authorization`-Header.
  `basicAuthResponse` muss in beiden Zuständen getestet werden: Default/true
  setzt die Basic-Challenge, explizit `false` unterdrückt nur die Challenge,
  während Basic-Login, Hash-Header und Logs unverändert funktionieren und
  `ApiKey`-Hinweise bei fehlendem Key-Header erhalten bleiben.
  Realm-Default, -Whitespace-Fallback, -Escaping, -Längengrenze und ein
  Custom-Realm im Compose-Smoke-Test sind mitzupflegen; Requests ohne
  Basic-Schema dürfen bei `basicAuth: true` keine Basic-Challenge auslösen
  und müssen bei `debugResponse: true` und fehlendem Key-Header weiterhin
  `WWW-Authenticate: ApiKey header="<headerName>"` liefern.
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
