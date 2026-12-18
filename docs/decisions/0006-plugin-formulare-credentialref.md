# 0006 - Plugin-Formulare: credentialRef statt secret

## Status

Accepted

## Context

Beim Freigeben des Plans für Manifest v1 (Aufgabe "Plugin SDK: finalise
manifest v1 and decision record 0003") hat der Operator zwei Vorgaben gemacht.

## Decision

- Aktionsformulare von Plugins haben keinen Feldtyp `secret`. Secret-Werte
  dürfen nie durch Plugins oder die API laufen (ADR 0002). Stattdessen gibt es
  den Feldtyp `credentialRef`, der einen bestehenden Eintrag des
  Credential-Stores des Executors per id auswählt. Der Store selbst kommt mit
  #9.
- Es wird keine neue Abhängigkeit (z. B. ajv) eingeführt, nur um die Beispiele
  gegen das JSON Schema zu validieren. Validierung mit zod plus Drift-Check
  gegen die eingecheckte Schema-Datei genügt.

## Consequences

- `packages/plugin-sdk` kennt `credentialRef`, aber kein `secret`.
- Die Beispielmanifeste werden per zod validiert; das JSON Schema wird nur auf
  Drift geprüft.
