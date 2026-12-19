# 0014 - Agent-Verwaltung für Admins: Festlegungen bei der Freigabe

## Status

Accepted

## Kontext

Die Aufgabe "api/web: Agent-Verwaltung für Admins (Token, Liste, Widerruf)"
(Teil 3 von 4 der Zerlegung von tezmanian/orvo#21) baut auf ADR 0013 auf. Bei
der Freigabe des Plans am 2026-12-19 hat der Operator folgende Punkte
festgelegt.

## Entscheidung

1. Das Klartext-Enrolment-Token erscheint genau einmal in der Antwort von
   `POST /api/agents/tokens` (`Cache-Control: no-store`) und sonst nirgends:
   nicht in Audit-Details, Logs, Fehlertexten, URLs, localStorage oder
   langlebigerem React-State. Ein Sentinel-Test deckt Audit-, Logger- und
   Fehlerpfade ab.
2. Je Erzeugen und je Widerrufen gibt es genau einen Audit-Eintrag, bei Erfolg
   und bei Fehlschlag.
3. Der Widerruf verlangt `{confirm: true}`, bevor der Executor kontaktiert wird.
4. Die Antwort-Schemas müssen exakt zu `services/executor/internal/agentreg/actions.go`
   passen (fail closed).
5. Es gibt kein neues ADR für diese Aufgabe und ADR 0013 wird nicht geändert; die
   Dokumentation steht in ARCHITECTURE.md und SPEC.md.
6. Es kommen keine neuen Abhängigkeiten hinzu.
7. Code, Kommentare, Commits und PR-Titel sind auf Englisch.

## Konsequenzen

- Diese Datei hält nur die Festlegungen der Freigabe fest; sie ist keine
  neue Architekturentscheidung.
