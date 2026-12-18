# 0006 - Lokale Entwicklung und Konfiguration

## Status

Accepted

## Context

Das Ticket "Local dev environment" nannte Docker Compose und PostgreSQL. Der
Betreiber hat bei der Freigabe (2026-12-18) entschieden, dass ADR 0005
verbindlich bleibt.

## Decision

1. Es gibt keine Compose-Datei und keinen Datenbank-Container.
2. Ein einziger Pfad-Ursprung: `DATABASE_URL` hat den Default
   `file:<ORVO_DATA_DIR>/orvo.db`. Relative Pfade werden gegen das
   Repository-Root aufgelöst (nicht gegen das Arbeitsverzeichnis eines
   Package-Skripts) und in `.env.example` dokumentiert.
3. Fehlermeldungen nennen Variable und Problem, geben aber nie den Wert von
   `DATABASE_URL` aus (spätere PostgreSQL-URLs können Passwörter enthalten).
4. Das Datenverzeichnis wird mit 0700 angelegt. Ist ein bestehendes
   Verzeichnis offener, wird gewarnt; ein nicht von Orvo angelegtes
   Verzeichnis wird nicht stillschweigend mit chmod geändert.
5. Executor-Adresse: Default `http://127.0.0.1:4100` wie in
   `services/executor`; die Config akzeptiert auch `https://` (mTLS kommt
   in #8).
6. zod in derselben Major-Version wie `packages/plugin-sdk` (kein zweites
   zod-Major im Lockfile).

## Consequences

- Die Compose-Akzeptanzkriterien des Tickets werden bewusst nicht umgesetzt.
- PostgreSQL bleibt einem späteren Ticket vorbehalten.
