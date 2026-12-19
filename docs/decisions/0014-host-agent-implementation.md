# 0014 - Host-Agent: Festlegungen bei der Umsetzung

## Status

Accepted

## Kontext

Bei der Freigabe des Plans für die Aufgabe „agent: Host-Agent mit Enrolment und
festen Aktionen“ (Teil 2 von 4 von tezmanian/orvo#21) hat der Operator am
2026-12-19 den Plan mit Änderungen freigegeben und dabei folgende Punkte
festgelegt.

## Entscheidung

1. **CI und AGENTS.md bleiben unberührt.** `.github/workflows/ci.yml` und
   `AGENTS.md` brauchen einen Menschen und werden in dieser Aufgabe nicht
   geändert. Nur `scripts/check-go.sh` wird erweitert und prüft
   `services/executor` und `services/agent`; die CI ruft das Skript bereits
   auf. Die Aktualisierung des Repository-Layouts in AGENTS.md wird als
   Follow-up in der PR-Beschreibung aufgeführt.
2. **Fingerprint-Modus für das Enrolment.** Wird `InsecureSkipVerify` genutzt,
   um die Zertifikatskette abzuholen, muss `VerifyPeerCertificate` die CA per
   SHA-256-Fingerprint finden (Vergleich in konstanter Zeit) und danach das
   Serverzertifikat vollständig allein gegen diese CA prüfen, einschließlich
   Hostname/ServerName. Ohne Treffer bricht der Agent ab, bevor das Token
   gesendet wird. Getestet wird mit einem falschen Fingerprint und mit einer
   anderen CA, die denselben Hostnamen präsentiert. Die CA-Datei bleibt der
   dokumentierte Standard.
3. **Schlüssel erst nach gültiger Antwort speichern.** Der Schlüssel wird erst
   nach einer erfolgreichen, vollständig validierten Enrolment-Antwort
   persistiert. Existiert `agent.crt`, wird ein erneutes Enrolment verweigert.
4. **Token und Widerruf.** Das Token kommt nur aus Datei, Stdin oder
   Umgebungsvariable, nie aus argv und nie in Logs. Bei HTTP 403 beendet sich
   der Agent mit Exit-Code ungleich 0, statt in einer Schleife weiterzupollen.
5. **Einziger exec-Pfad.** Der einzige Prozessaufruf ist der feste argv von
   `/usr/bin/systemctl` mit `--` vor der Unit; ein Quelltext-Test sichert das
   ab. Die Aktionsnamen sind die des gemergten Executors (`host.system.info`,
   `host.service.status`).
6. **Rahmen.** Kein neues ADR für diese Umsetzung der bestehenden Entscheidung
   zum Host-Agent (0013); nur die Go-Standardbibliothek. Code, Kommentare,
   Commits und PR-Titel sind auf Englisch.

## Konsequenzen

- Die CI-Datei und AGENTS.md müssen von einem Menschen angepasst werden, sobald
  das gewünscht ist.
- Fingerprint-Modus und CA-Datei sind beide möglich; dokumentiert und
  empfohlen ist die CA-Datei.
