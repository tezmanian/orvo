# 0010 - Credential-Store des Executors: Aktionen statt Routen

## Status

Accepted

## Context

Die Aufgabe „executor: verschlüsselter Credential-Store und Endpunkte“ (Teil 1
von 3 von tezmanian/orvo#9) setzt ADR 0002 um. Bei der Freigabe des Plans
(2026-12-18) hat der Operator folgende Vorgaben gemacht. Ein früherer Plan
wurde abgelehnt, weil er eigene `/credentials`-Routen vorsah.

## Decision

1. Es gibt keine HTTP-Routen unter `/credentials`. Die Operationen sind
   Executor-Aktionen in der bestehenden Registry (ADR 0009):
   `credentials.entry.create`, `credentials.entry.replace`,
   `credentials.entry.delete` (destruktiv, nutzt den vorhandenen
   Bestätigungstoken-Ablauf) und `credentials.entry.list`. Alle haben die
   Mindestrolle `admin`, laufen nur über `POST /actions` und haben typisierte
   Parameter-Schemas.
2. Secret-Werte reisen nur in den Aktionsparametern. Ein Marker-Secret darf
   weder im Aktionslog noch in Fehlerantworten auftauchen; ein Test sichert das
   ab.
3. Bei `credentials.entry.create` existiert die id noch nicht. Das Target ist
   daher der Credential-Typ (z. B. `kubeconfig`); der Store erzeugt die id und
   der Handler gibt sie zurück. `replace` und `delete` nutzen die id als
   Target.
4. Das Params-Größenlimit der Registry lässt sich pro Aktion überschreiben
   (Opt-in, Standard unverändert). `create` und `replace` setzen 128 KiB.
   Das Größenlimit pro Credential-Typ liegt im credstore: `kubeconfig` 96 KiB,
   alle anderen Typen 8 KiB. Beide Limits werden getestet.
5. Der Credential-Store verschlüsselt jeden Eintrag mit AES-256-GCM
   (AAD = id + 0x00 + type, frischer Nonce pro Schreibvorgang, strenges
   id-Muster, Typ-Allowlist, Name pro Typ eindeutig, atomares Schreiben mit
   0600). `executor init` legt die Schlüsseldatei an (bei vorhandener PKI wird
   der Schlüssel nachgerüstet, ohne `-force` nie überschrieben); `serve`
   startet ohne gültigen Schlüssel nicht. Die Backup-Doku behandelt
   Schlüsseldatei und `credentials/` getrennt. Keine weitere ADR.

## Consequences

- Neue Funktionen, die Aktionsparameter loggen oder in Fehlermeldungen
  ausgeben, würden Secrets leaken; der Marker-Test muss dafür erweitert werden.
- Das Per-Action-Limit ist ein Opt-in; bestehende Aktionen behalten 16 KiB.
- Schlüsselverlust oder `init -force` macht gespeicherte Credentials
  unwiederbringlich.
