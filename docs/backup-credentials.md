# Backing up the executor credential store

The executor keeps credentials in two separate places below its data directory
(`ORVO_EXECUTOR_DATA_DIR`, default `./data/executor`):

| What              | Path                         | Contents                       |
| ----------------- | ---------------------------- | ------------------------------ |
| Key file          | `<data-dir>/credentials.key` | 32 random bytes (AES-256 key)  |
| Encrypted entries | `<data-dir>/credentials/`    | One `<id>.json` file per entry |

An entry can only be decrypted with the key that sealed it. Both parts are
needed to restore credentials, and neither is useful alone.

## Rules

- **Back up the key file and the `credentials/` directory separately**, in
  different places and with different access rights. A backup that holds both
  together gives whoever reads it every secret.
- **Losing the key file means losing all stored secrets.** There is no recovery.
  Re-create the entries (`credentials.entry.create`) after a new `executor init`.
- Keep the file modes: key file `0600`, directory `0700`, entries `0600`. The
  executor refuses to start if the key file or an entry is accessible by
  group/others.
- Do not run `executor init -force` on a working installation: it replaces the
  key (and the PKI) and makes every existing entry unreadable. `serve` then
  stops with an authentication error for the stored entries.
- Never put the key file into version control, logs or chat.

## Restore

1. Stop the executor.
2. Restore `credentials.key` and the `credentials/` directory from the same
   point in time (or any entries sealed with that key) into the data directory.
3. Check the modes (`chmod 600 credentials.key`, `chmod 700 credentials`,
   `chmod 600 credentials/*.json`).
4. Start the executor. It verifies every entry on start-up.

## Upgrading an existing installation

Executors installed before the credential store have no key file, and `serve`
refuses to start without one. Run `executor init` once: with an existing PKI it
leaves the PKI untouched and only creates the missing key. Then back up the key
file as described above.
