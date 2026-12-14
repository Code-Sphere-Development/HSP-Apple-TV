# HSP-Apple-TV

HomeSphere-Plugin für **Apple TV** (Plugin-ID `appletv`). Es steuert Apple TVs
im lokalen Netzwerk mit dem Companion-Protokoll der Fernbedienungs-App – ohne
Cloud, ohne Apple-Konto.

## Was es kann

Pro gekoppeltem Apple TV legt das Plugin ein Gerät an mit:

- **Apple TV** (Media Player): ein/aus (Wake/Sleep), Wiedergabe/Pause.
  Der Zustand „an“ heißt wach oder inaktiv; Schlafzustand und Bildschirmschoner
  gelten als „aus“.
  - **Fernbedienung** über den Befehl `send_key`: hoch, runter, links, rechts,
    `select` (OK), `menu` (Zurück), `home`, `play_pause`, `volume_up`,
    `volume_down`. Der Kern bietet genau diese Tasten an (Attribut `keys`).
  - **Apps starten** über `play_media`: die installierten Apps als
    Medienliste (Bundle-ID, Name, Art `app`); die Liste wird alle zehn Minuten
    aktualisiert. Die zuletzt aus HomeSphere gestartete App steht als `source`
    im Zustand (`select_source` wird nicht angeboten).
- **Verbunden** (Konnektivität) sowie Diagnose: Anzeigezustand (wach, inaktiv,
  Bildschirmschoner, schläft), Adresse, Modell.

Ist der Apple TV nicht erreichbar, werden seine Fähigkeiten „nicht verfügbar“
(nie „aus“); pro Zustandswechsel wird eine Warnung protokolliert, die
Verbindung wird mit Backoff (5 s bis 60 s) neu aufgebaut. Ändert sich die
IP-Adresse, sucht das Plugin den Apple TV per mDNS wieder (Erkennung über die
AirPlay-Geräte-ID) und speichert die neue Adresse.

## Hinzufügen

„Gerät hinzufügen“ → **Apple TV koppeln**. Das Plugin sucht Apple TVs per mDNS
(`_companion-link._tcp`, `_airplay._tcp`) und listet sie nach Namen. Mit
**Koppeln** zeigt der Fernseher einen vierstelligen PIN; ihn in HomeSphere
eingeben, optional einen Namen vergeben. Mehrere Apple TVs sind möglich.
Nur falls die Suche nichts findet, gibt es unter „Weitere Angaben (optional)“
die manuelle Eingabe der IP-Adresse (der Companion-Port wird dann ebenfalls
per mDNS ermittelt). Der Apple TV erlaubt je Kopplung einen PIN-Versuch; bei
falschem PIN beginnt die Kopplung neu. Entfernen: Seite „Apple TV“ →
„Entfernen“ (die Kopplung selbst bleibt auf dem Apple TV bestehen und lässt
sich dort unter Einstellungen → Fernbedienungen und Geräte löschen).

## Sicherheit

- Der PIN wird nur für den Kopplungsschritt verwendet, nie gespeichert oder
  protokolliert.
- Die langlebigen Schlüssel (Ed25519-Schlüssel, Kennung des Apple TV) liegen in
  `devices.json` im Datenverzeichnis des Plugins (atomar geschrieben, `0600`)
  und tauchen nie in Logs, Zuständen oder Aktionsergebnissen auf.
- Adressen für Suche und Kopplung sind auf private/Link-local-IPv4 beschränkt;
  alle Netzwerkzugriffe haben Zeitlimits, Frames sind auf 1 MiB begrenzt,
  die mDNS-Suche ist zeitlich (3 s) und in der Anzahl der Pakete begrenzt.

## Was geprüft ist und was nicht

**Geprüft (automatische Tests, keine echten Geräte):** TLV8, OPACK, SRP-6a
(3072 Bit, SHA-512), HAP-Pair-Setup und Pair-Verify, der verschlüsselte
Companion-Rahmen, Befehle, Zustände, Wiederverbindung, Adresswechsel, Aktionen,
Speicherung und die sandbox-sichere Seite – jeweils gegen einen **selbst
geschriebenen Apple-TV-Simulator**, der die Gegenseite nach meinem Verständnis
des Protokolls implementiert.

**Nicht gegen einen echten Apple TV getestet.** Die Protokolldetails stammen aus
dem Verständnis der offenen Implementierung pyatv (MIT, nur gelesen, kein Code
übernommen). Annahmen, die an echter Hardware abweichen könnten: Rahmen-Layout
und Felder der Kopplungsnachrichten (`_pd`, `_pwTy`, `_auTy`), die Hashes von
SRP bei führenden Nullbytes, die Nachrichten `_systemInfo`/`_touchStart`/`_sessionStart`/
`TVRCSessionStart`/`_interest`, die Codes der Tasten und des Anzeigezustands
(`FetchAttentionState`) sowie die Zuordnung „Bildschirmschoner = aus“. Beantwortet
der Apple TV `FetchAttentionState` nicht (neuere tvOS-Versionen), bleibt der
Player verfügbar und übernimmt den Zustand aus den Ereignissen `SystemStatus`/
`TVSystemStatus`; ohne bekannten Zustand zeigt er „unbekannt“. Fehler
zeigen sich beim Koppeln oder bei der ersten Verbindung als „Kopplung
fehlgeschlagen“ bzw. „nicht erreichbar“.

## Grenzen

- **Keine Wiedergabeinformationen** (Titel, Position, Wiedergabestatus) und
  keine Lautstärke als Wert: sie laufen über MRP/AirPlay 2, das hier nicht
  umgesetzt ist. „Wiedergabe“ und „Pause“ drücken dieselbe Play/Pause-Taste
  (Umschalter, weil der Wiedergabestatus unbekannt ist). Weiter/Zurück,
  `set_volume` und Stummschaltung (`mute`) sind nicht möglich; Lautstärke nur als Tasten lauter/leiser (steuert,
  was der Apple TV per HDMI-CEC/IR weitergibt).
- Einschalten geht nur, solange der Apple TV die Companion-Verbindung annimmt;
  im Tiefschlaf kann er „nicht verfügbar“ sein.
- Nur IPv4. Nur Apple TVs (Modellkennung `AppleTV…`), keine HomePods.
- Die Seite „Apple TV“ steuert nicht; Steuern geschieht auf Dashboards.

## Docker

Die mDNS-Suche braucht Multicast im selben Netz: HomeSphere (und damit das
Plugin) mit **Host-Netzwerk** starten (`network_mode: host`), sonst findet die
Suche nichts; die manuelle Adresse und gespeicherte Geräte funktionieren auch
im Bridge-Netz, solange die IP erreichbar ist (der Port muss dann bekannt sein –
also vorher per Suche gekoppelt).

## Installation

HomeSphere → Verwaltung → Erweiterungen → Plugins → **Von GitHub installieren**
(Release-Paket für linux/amd64, linux/arm64, darwin/arm64).

## Entwicklung

```
make build                 # plugin/plugin-appletv
make test                  # go test ./...
make check SMARTHOME=/pfad/zu/bin/smarthome   # market pack
make package               # dist/*.tar.gz
```

Abhängigkeiten: HomeSphere-SDK, `golang.org/x/crypto` (ChaCha20-Poly1305,
HKDF; BSD-3), `golang.org/x/net` (DNS-Nachrichten, Multicast; BSD-3). SRP,
HAP, OPACK und TLV8 sind selbst implementiert.

## Logo

Das Logo (`plugin/ui/logo.svg`) stammt von [Simple Icons](https://simpleicons.org) (CC0). Die Marke gehört ihrem jeweiligen Inhaber; die Nutzung des Logos bedeutet keine Verbindung zum Inhaber.
