# 0013 - Plugin-Prozess-Supervision: Startkonvention und Transport

## Status

Accepted

## Context

Die Aufgabe „api: Plugin-Prozess-Supervision und Core-Protokoll" (Teil 2 von 4
der Zerlegung von tezmanian/orvo#15) startet freigegebene und aktivierte
Plugins als eigene Prozesse (ADR 0003). Manifest v1 hat kein Entry-Feld. Bei der
Freigabe des Plans (2026-12-18) hat der Operator Vorgaben dazu gemacht.

## Decision

1. **Startkonvention.** Der Core startet `process.execPath` (nie `node` aus
   `PATH`) mit dem festen Einstiegspunkt `<pluginDir>/dist/index.js`. Der echte
   Pfad (realpath) wird aufgelöst; der Start wird verweigert, wenn er außerhalb
   des Plugin-Verzeichnisses liegt oder ein Symlink ist. `shell: false`, feste
   Argumentliste. Plugin-SDK und Manifest bleiben unverändert; das fehlende
   Entry-Feld wird in der PR als Follow-up vermerkt.
2. **Transport.** In diesem Teil ist stdio der einzige Transport (kein
   Unix-Socket, daher keine Socket-Berechtigungen zu verwalten). Das wird
   dokumentiert.
3. **Umgebung.** Die bereinigte Umgebung ist eine Allowlist (`PATH`, `LANG`,
   `TZ` plus `ORVO_PLUGIN_ID` und `ORVO_PLUGIN_PROTOCOL`). Ein Test stellt sicher,
   dass geheimnisartige Variablen des Elternprozesses (z. B.
   `ORVO_SESSION_SECRET`, `DATABASE_URL`) das Kind nicht erreichen.
4. **stderr und Streams.** stderr wird mit einer Größenobergrenze gelesen und
   nie vollständig geloggt, höchstens ein kurzer, gekürzter Auszug. Jeder
   Kind-Stream bekommt einen `error`-Handler (EPIPE), damit der Core nicht
   abstürzt.
5. **Sandbox.** Das Fehlen einer Sandbox wird in ARCHITECTURE.md ehrlich
   benannt.
6. **Dokumentation.** ADR 0003 bleibt unverändert; der Operator wollte keinen
   neuen ADR, der Inhalt steht in ARCHITECTURE.md. Dieser Eintrag hält die
   Vorgaben des Operators fest.

## Consequences

- Plugins müssen ihren Einstiegspunkt unter `dist/index.js` bauen, bis das
  Manifest ein Entry-Feld bekommt (Follow-up, braucht Review des SDK).
- Unix-Sockets als Transport sind in diesem Teil nicht vorgesehen.
