# Design: Wazuh-Plugin für Checkmk 2.5, Wazuh 4.14 und 5.0

Stand: 2026-12-27. Status: freigegeben ("leg los, sobald der Prüfer fertig ist"),
danach um die Funde des Prüfers ergänzt.

## Ziel und Anlass

Das Plugin (0.0.5) stammt aus der Zeit von Checkmk 2.4 und Wazuh 4.14. Es soll
vollständig auf Checkmk 2.5 laufen, fachlich komplett geprüft und gegen echte
Wazuh-Instanzen getestet sein. Mit Wazuh 5.0 (15.12.2026) funktioniert es
nicht: `GET /manager/info` fehlt dort, der Agent bricht ab.

**Vom Auftraggeber entschieden:** Wazuh 4.14 und 5.0 werden beide unterstützt.
Alles, was unten mit *(Vorschlag)* markiert ist, ist eine Festlegung des
Entwurfs, keine Vorgabe des Auftraggebers.

## Ziele

- Ein Plugin, das die Wazuh-Version selbst erkennt; keine Option in der Regel.
- Ein Upgrade 4.14 → 5.0 erhält Servicenamen und Regeln, wo es die Daten noch gibt.
- Teilausfälle sind sichtbar, statt dass Services stillschweigend veralten.
- Jeder Check ist gegen echte Antworten beider Versionen geprüft.

## Nicht-Ziele

- Keine Abfrage des Wazuh-Indexers. SCA, FIM und Schwachstellen aus 5.0
  gehören nicht zu dieser Arbeit.
- Keine Unterstützung für Checkmk 2.4 oder Wazuh vor 4.14.
- Kein MKP-Build und kein Release ohne ausdrücklichen Auftrag.

## Was ein Fehlschlag wäre

- Fehlalarme nach dem Update, weil Einheiten falsch verstanden wurden.
- „OK“, obwohl Daten fehlen oder der API-Benutzer keine Rechte hat.

## Ansätze

| | Idee | Vorteil | Nachteil |
|---|---|---|---|
| **A (gewählt)** | Agent erkennt die Version und liefert ein einheitliches Sektionsformat | Services und Regeln überstehen das Upgrade, Unterschiede an einer Stelle | Agent wird größer |
| B | Agent reicht Rohdaten durch, Checks werten beide Formate aus | kleiner Agent | Fallunterscheidung in vielen Checks |
| C | getrennte Checks für 5.0 | 4.14-Code fast unberührt | neue Services, Verlust von Regeln und Historie |

A wurde empfohlen; der Auftraggeber hat nach der Empfehlung gefragt und die
Wahl damit überlassen.

## Ausgangslage Checkmk-API

Check-API v2, Rulesets v1, Graphing v1 und Server-Side Calls v1 sind in 2.5.0p15
die aktuellen stabilen Versionen, und das Plugin nutzt sie bereits. Die
Portierung besteht deshalb aus:

- **Passwort-Store:** `cmk.password_store.v1_unstable`. Der Agent bekommt
  `--password-id`; `--password` bleibt für Tests von Hand. *(Vorschlag; die API
  ist in 2.5 als instabil markiert und soll mit 3.0.0 stabil werden, der Import
  muss dann angepasst werden.)*
- `version.min_required` = `2.5.0`.
- Regelwerke für Checks mit Item (`wazuh_daemon_stats`, `wazuh_sca`) auf
  `HostAndItemCondition` umstellen; bisher sind sie nicht pro Item einstellbar.
- Zeitspannen als `TimeSpan` statt Sekunden-Ganzzahl; gespeicherte Werte werden
  per `migrate` übernommen.
- Passende Einheiten beim Graphing (`TimeNotation`, `IECNotation`), fehlende
  Metrikdefinitionen (Uptime) ergänzen, Man-Pages für alle Checks.

## Agent

1. `POST /security/user/authenticate`, danach `GET /`. Hauptversion aus
   `api_version` (führendes `v` erlaubt). Unter 4 oder über 5: Abbruch mit
   klarer Meldung.
2. Ein Collector für beide Hauptversionen; sie unterscheiden sich im Basispfad
   (`/manager` oder `/cluster/{node}`) und in den Funktionen zur Normalisierung.
3. Ausgabe der Sektionen aus diesen Strukturen, unabhängig von der Version.

| Daten | 4.14 | 5.0 |
|---|---|---|
| Node-Name | `/cluster/local/info` (falls Cluster aktiv) | `/cluster/local/info` |
| Manager-Info | `/manager/info` | `/cluster/{node}/info` |
| Prozesse | `/manager/status` | `/cluster/{node}/status` (`running`) |
| Readiness | – | `/cluster/{node}/status` (`ready`) |
| Daemon-Statistik | `/manager/daemons/stats` | `/cluster/{node}/daemons/stats` |
| Logs | `/manager/logs/summary` | `/cluster/{node}/logs/summary` |
| TLS-Zertifikat | – | `/cluster/{node}/daemons/remoted/tls` |
| Cluster | `/cluster/status`, `/cluster/healthcheck` | gleich; `enabled` fehlt und gilt als „ja“, `n_active_agents` fehlt: Metrik entfällt statt 0 |
| Agents | `/agents/summary/status`, `/agents`, `/agents/outdated` | gleich |
| Ruleset, Tasks | `/rules`, `/decoders`, `/tasks/status` | – |
| SCA, Syscheck | `/sca/{id}`, `/syscheck/{id}/last_scan` | – |

**Namen:** `wazuh-manager-remoted` (5.0) wird zu `wazuh-remoted` normalisiert,
damit Items und Regeln erhalten bleiben.

**Fehlerbehandlung**
- Verbindung, Anmeldung oder `GET /` scheitern: Exit-Code ≠ 0 mit
  verständlicher Meldung; Checkmk zeigt sie am Service „Check_MK“.
- Ein einzelner Endpunkt scheitert: Die übrigen Sektionen kommen trotzdem. Der
  Fehler steht in der API-Sektion, und „Wazuh API“ wird WARN mit Endpunkt und
  Ursache (z. B. fehlende Rechte bei 403).
- SCA und Syscheck kosten in 4.14 je aktivem Agent zwei Abfragen. Bei einem
  Limit von 300 Abfragen pro Minute (Beispielwert der Spec, wird live geprüft)
  reicht das für rund 140 Agents. Größere Umgebungen müssen das Limit in Wazuh
  erhöhen; das steht in README und Regelhilfe. Kein Zwischenspeicher.
  *(Vorschlag)*
- 401: einmal neu anmelden. 429 (Rate-Limit): keine weiteren Abfragen pro
  Agent, Meldung über „Wazuh API“.

**Weitere Änderungen**
- `/agents` wird seitenweise gelesen; bisher fehlt alles ab Agent 501.
- Abfragen ohne Auswertung entfallen: `/overview/agents`, `/rootcheck/...`.
- Der urllib-Ersatzweg entfällt, `requests` gehört zu Checkmk.
- Optionales Feld „API-Adresse“ in der Regel, sonst IP des Hosts, sonst
  Hostname. Ohne das Feld schlägt die Zertifikatsprüfung bei Zertifikaten ohne
  IP-Eintrag fehl. *(Vorschlag)*

## Services

| Service | 4.14 | 5.0 | Änderung |
|---|---|---|---|
| Wazuh API | ja | ja | meldet Teilausfälle |
| Wazuh Manager | ja | ja | Pflichtprozesse je Version; ein konfigurierter, aber nicht gemeldeter Prozess ist CRIT, außer es gibt ihn in dieser Wazuh-Version nicht (5.0: z. B. syscheckd, logcollector, execd); dann nur ein Hinweis in den Details |
| Wazuh Cluster | ja | ja | Mindestzahl Nodes bleibt |
| Wazuh Agents | ja | ja | unverändert |
| Wazuh Agents Outdated | ja | ja | unverändert |
| Wazuh Daemon %s | ja | ja | Raten statt Zählerstände, Queue als Prozent |
| Wazuh Logs | ja | ja | unverändert |
| Wazuh Node Readiness | – | neu | je Daemon `ready`; nicht bereit = WARN, einstellbar |
| Wazuh Agent TLS Certificate | – | neu | Restlaufzeit WARN < 30, CRIT < 7 Tage; ungültige Kette = CRIT |
| Wazuh Ruleset, Wazuh Tasks | ja | – | |
| Wazuh Agent (Piggyback) | ja | ja | Manager und Node nur, wenn gemeldet (fehlen in 5.0) |
| Wazuh SCA %s, Wazuh Syscheck (Piggyback) | ja | – | doppelte Score- und Alters-Ausgabe entfällt |

Die reinen 4.14-Services werden nach einem Upgrade auf 5.0 bei der nächsten
Service-Discovery als verschwunden gemeldet.

**Pflichtprozesse als Standard** *(Vorschlag)*
- 4.14: wie bisher (analysisd, remoted, syscheckd, logcollector, modulesd, db, execd).
- 5.0: analysisd, remoted, modulesd, db, clusterd. `authd` ist optional, `apid`
  läuft, wenn die API antwortet.
- Ist der in der Regel genannte Knoten nicht mit dem Cluster verbunden: CRIT.

**Cluster** *(Vorschlag)*: Detail-Services beschreiben genau einen Node, ohne
Angabe den, der die Abfrage beantwortet. „Wazuh Cluster“ zeigt alle Nodes.
Weitere Nodes werden als eigene Hosts angelegt. In 5.0 läuft auf Workern keine
API (`wazuh-manager-apid` gibt es nur auf dem Master). Die Regel bekommt
deshalb das optionale Feld „Cluster-Node“: Der Host fragt den Master
(Feld „API-Adresse“) nach diesem Node. Mit gesetztem Node liefert der Agent nur
die Node-Daten (API, Manager, Daemons, Logs, Readiness, TLS), keine
clusterweiten Sektionen und kein Piggyback. Das Feld gilt auch für 4.14
(`/cluster/{node}/...` gibt es dort ebenfalls). Auf Workern ist `apid` in 5.0
kein Pflichtprozess.

**Zähler und Queues**
- Fortlaufende Zähler (Bytes, Events, Alerts, Queries) werden mit `get_rate`
  zu Raten und bekommen neue Metriknamen, damit alte Kurven nicht mit anderer
  Einheit weiterlaufen.
- remoted-Queue: `usage / size`, denn `usage` ist eine Anzahl (4.14) bzw. eine
  Bytezahl (5.0). `size` 0 heißt unbegrenzt: kein Prozentwert.
- analysisd 5.0: `router.queue.usage.percent`, `router.events.processed`,
  `router.events.dropped`, `router.eps.1m` aus der Metrikliste.

## Annahmen, die der Live-Test klären muss

Beispiele in der Spec sind keine Belege. Vor dem Schreiben der jeweiligen
Checks werden an echten Instanzen geprüft:

1. Liefern analysisd-Queues in 4.14 Werte von 0–1 oder 0–100?
2. Einheit und Art (Summe oder Momentanwert) von `wazuh-db` `time.execution`.
3. Welche Daemons meldet 5.0 bei `daemons/stats`?
4. Wie sieht Readiness ohne Indexer und mit abgeschaltetem `authd` aus?
5. Welches Rate-Limit gilt ab Werk, und wie antwortet die API darüber?
6. Welche Rechte braucht ein Nur-Lese-Benutzer in beiden Versionen?

## Tests

**Unit-Tests:** Antworten beider Versionen als Fixtures, aufgezeichnet von den
Testinstanzen und bereinigt. Für jeden gefundenen Fehler zuerst ein Test, der
ihn zeigt.

**Testinstanzen:** offizielle Images `5.0.0` und `4.14.12` in einem eigenen
Docker-Netz, das der Devcontainer erreicht. Die Compose-Dateien liegen in
`tests/integration/`. Die Versionen laufen nacheinander, um RAM und
Plattenplatz zu schonen. Fremde Container werden nicht angefasst.

**Szenarien je Version**
- Normalbetrieb mit aktiven, getrennten und nie verbundenen Agents
- Cluster mit zwei Nodes, danach ein Node gestoppt
- gestoppter Daemon
- falsches Passwort, Benutzer ohne Rechte, API nicht erreichbar, Zertifikatsfehler
- mehr als 500 registrierte Agents
- mehrere Abfragen in Folge (Raten, Neustart eines Daemons, abgelaufenes Token)
- nur 5.0: Readiness und Zertifikat; nur 4.14: SCA, Syscheck, Tasks, Ruleset

**In Checkmk:** Regel anlegen, Discovery, Check, Piggyback-Hosts, Regeln und
Graphen in der GUI. Prüfen, dass das Passwort nicht in der Prozessliste steht.
Mit bestehenden 0.0.5-Regeln prüfen, dass sie weiter laden.

**Abschluss:** `.devcontainer/ci.sh` vollständig grün.

## Lieferumfang

Code, Tests, Man-Pages, README, Changelog, Manifest `package` mit Version
`1.0.0` *(Vorschlag, wegen neuer Mindestversion und Metriken)*.

## Dem Umsetzer überlassen

Aufteilung des Agents in Funktionen und Klassen, gemeinsame Hilfsfunktionen
für die Checks, genaue Metriknamen, Aufbau der Fixtures.
