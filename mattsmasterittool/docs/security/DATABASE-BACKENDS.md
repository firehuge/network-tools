# MMIT database backends (B-87)

MMIT stores its data in a single SQLite database by default. This page describes the default, the opt-in SQLCipher backend, and the
PostgreSQL-over-TLS preparation path. Nothing on this page changes a default install: when `MMIT_DB_ENGINE` is unset, MMIT uses plain
SQLite exactly as before.

| Engine (`MMIT_DB_ENGINE`) | Status in this release | Encryption at rest | Transport |
|---|---|---|---|
| `sqlite` (default, or unset) | Supported, zero-config | None at the database layer; use host volume encryption (LUKS, cloud volume encryption) | Not applicable (local file) |
| `sqlcipher` | Opt-in, single node; needs the optional `sqlcipher3` or `pysqlcipher3` driver; live-tested with `sqlcipher3-binary` (B-90) | SQLCipher AES-256 over the whole database file (cipher compatibility 4) | Not applicable (local file) |
| `postgresql` | Preparation only: DSN/TLS validation, connection adapter and schema migration validator. MMIT does not yet serve application data from PostgreSQL | Depends on the PostgreSQL server's storage | TLS required: `sslmode=verify-full` (or `verify-ca`) |

The read-only status summary is `backend_status()` in `app/db.py` / `app/db_backend.py`, also available as
`python -m app.db_backend --status`. It reports the engine, posture and driver availability only, never DSNs, passwords, keys or file
paths. The same posture appears on **Settings > Sign-in security > Encryption at rest** and in
`GET /api/v1/security/encryption-at-rest` as `db_backend`, `db_backend_ready`, `db_backend_encryption` and `db_backend_tls`.

## SQLite (default) and host encryption

- One file (`ITOPS_DB`), WAL journal mode, no configuration.
- The database file itself is not encrypted. For encryption at rest, place the data directory on an encrypted volume (dm-crypt/LUKS,
  eCryptfs, fscrypt, ZFS native encryption, or a provider-encrypted cloud volume with an operator attestation).
- The B-51 check reports the detected posture.

## SQLCipher (opt-in, single node)

1. Install an optional driver into MMIT's virtual environment: `pip install sqlcipher3` (or `pysqlcipher3`). The driver is not bundled.
2. Provide the database passphrase through one of:
   - `MMIT_DB_KEY`: the passphrase in the service environment (for example a systemd `EnvironmentFile` readable only by the service user), or
   - `MMIT_DB_KEY_FILE`: a file containing the passphrase (mode 0600, owned by the service user).
3. Set `MMIT_DB_ENGINE=sqlcipher` and start MMIT.

On every connection MMIT runs `PRAGMA cipher_compatibility = 4`, then `PRAGMA key = '...'`, then verifies decryption with
`SELECT count(*) FROM sqlite_master`. A missing driver, a missing passphrase, or a wrong passphrase stops startup with a clear error.
The passphrase is never logged, never written to the database, and never included in error messages or status output.
A raw 256-bit key can be supplied in SQLCipher's `x'...'` hex form.

Notes:
- Start with a new database, or migrate an existing plaintext database with SQLCipher's `sqlcipher_export()`; MMIT does not convert files
  automatically.
- Losing the passphrase means losing the database. Keep it in your organisation's secret store and in backups of that store.
- Backup, restore and key-vault helpers open database files through `db_backend.connect_file()` / `backup_file()`, which use the
  SQLCipher driver and passphrase when `MMIT_DB_ENGINE=sqlcipher` and plain `sqlite3` otherwise. Self-backup snapshots, restore,
  backup validation/preview, the `/backup` download copy, the PostgreSQL reporting mirror read, and key-vault inventory and
  re-encryption therefore work on an encrypted database, and snapshots stay encrypted with the current passphrase.
- Passphrase rotation: stop MMIT, then call `db_backend.rekey_sqlcipher(new_passphrase)` (it runs `PRAGMA rekey`, then verifies the
  file opens with the new passphrase and passes `integrity_check`). Update `MMIT_DB_KEY` / `MMIT_DB_KEY_FILE` before starting MMIT
  again. Backups taken before the rotation stay encrypted with the old passphrase.
- SQLCipher connections use the driver's own `Row` factory (`sqlite3.Row` rejects SQLCipher cursors).
- Still recommended for lab/evaluation use until SQLCipher has been exercised on a long-running server install.
- FIPS note: the cipher library bundled with a SQLCipher driver may not be a FIPS-validated module. On FIPS systems prefer host volume
  encryption unless your SQLCipher build is validated.

## PostgreSQL over TLS (preparation)

PostgreSQL support is being prepared for multi-user enterprise deployments. In this release:

- `MMIT_DB_ENGINE=postgresql` with `MMIT_DB_DSN=postgresql://USER@HOST:5432/DB?sslmode=verify-full&sslrootcert=/path/ca.pem` is
  validated: `sslmode` must be `verify-full` or `verify-ca`. `disable`, `allow`, `prefer`, `require` and an unset `sslmode`
  (libpq defaults to `prefer`, which allows plaintext) are rejected. `MMIT_DB_ALLOW_INSECURE_DEV=1` relaxes this only for a local
  development database on localhost or a Unix socket.
- The optional driver is `psycopg` v3 (preferred) or `psycopg2`.
- Authentication: configure the server and client for **SCRAM-SHA-256** (`password_encryption = scram-sha-256`; `scram-sha-256` entries
  in `pg_hba.conf`) and never `md5`, `password` or `trust` for remote connections.
- Server side, require TLS (`ssl = on`, and `hostssl` rules only in `pg_hba.conf`).
- `app.db.conn()` refuses to serve application traffic from PostgreSQL and says so, rather than failing halfway: MMIT's queries still
  use the SQLite dialect.

### Migration validation

```
python -m app.db_backend --validate-pg            # JSON report
python -m app.db_backend --validate-pg --show-ddl  # also include the translated DDL
python -m app.db_backend --validate-pg --no-execute
```

The validator initialises a throwaway SQLite database with MMIT's full schema, translates every table and index to PostgreSQL
(`translate_sqlite_ddl_to_pg`: `INTEGER PRIMARY KEY` to `BIGINT GENERATED BY DEFAULT AS IDENTITY`, `IFNULL` to `COALESCE`,
`BLOB` to `BYTEA`), lists dialect gaps such as SQLite triggers and views, and counts SQLite-dialect constructs in MMIT's Python
sources (`INSERT OR REPLACE`, `PRAGMA`, `lastrowid`, SQLite date functions and so on). When local PostgreSQL server binaries
(`initdb`, `pg_ctl`) are installed, it also applies the translated DDL to a throwaway local cluster and reports what PostgreSQL rejects.

Current findings on this release (B-90, PostgreSQL 17.12): 637 schema objects (456 tables, 123 indexes, 57 triggers, 1 view).
After the B-90 translator fixes, 579 objects apply cleanly: all 450 ordinary tables, all 123 indexes, the view, and the 5 FTS5 shadow
tables. The translator now double-quotes identifiers that are PostgreSQL reserved words (a column named `end` in 7 tables), rewrites
SQLite single-quoted identifiers (used by FTS5 shadow tables) to double quotes, adds `TEXT` to columns declared without a type, and
drops `WITHOUT ROWID`. The 58 objects that still fail are documented dialect gaps: the 57 triggers whose bodies use SQLite syntax and
the FTS5 virtual table, which needs a PostgreSQL full-text replacement. The query layer is not ready:
`runtime_ready` is `false` until a query translation or rewrite layer exists.

## API v1 stability

`tests/snapshots/api_v1_contract.json` locks every documented `/api/v1/*` operation (method, required scopes, parameters including
`limit`/`page`/`after_id` pagination, and response fields). `tests/test_api_contract.py` fails on removed or renamed routes,
incompatible scope changes, lost pagination, and removed or renamed response fields. Additive routes, optional parameters and fields pass.
After a deliberate, reviewed addition, refresh the baseline with `python tests/api_contract_snapshot.py --update-snapshot`
(or `MMIT_UPDATE_API_SNAPSHOT=1`).

## B-90 live encrypted-database proof

`tests/test_b90_encrypted_db_live.py` runs real database engines locally (no mocks) and skips a part with a clear reason when its
engine is not installed.

**SQLCipher (live, `sqlcipher3-binary` 0.6.0, SQLCipher 4.12.0 community, SQLite 3.51.1):**
- `MMIT_DB_ENGINE=sqlcipher` with `MMIT_DB_KEY`: `db.init()` creates the full schema and insert/select/update/delete work.
- The raw file does not start with `SQLite format 3`; plain `sqlite3` reports "file is not a database", and the SQLCipher driver with a
  wrong passphrase cannot read it.
- `atrest.assess()` reports `status=encrypted`, `db_format=sqlcipher` (non-plaintext header plus successful decryption and
  `PRAGMA cipher_version`), `db_backend=sqlcipher`, `db_backend_ready=true`.
- Self-backup archive, validation, preview, temporary round-trip restore, `/backup` download copy and key-vault inventory succeed, and
  the snapshots stay encrypted. A restore returns the live encrypted database to the backup state with `integrity_check` ok.
- `PRAGMA rekey` rotation: the old passphrase is refused, the new one opens the data, and backup/restore still works afterwards.

**PostgreSQL over TLS (live, ephemeral local PostgreSQL 17.12 with a self-signed test CA):**
- `connect_postgresql()` rejects `sslmode=disable`, `prefer` and `require` before connecting.
- `sslmode=verify-full` and `verify-ca` connect over TLSv1.3 (`SELECT 1`, `ssl_in_use` true, `pg_stat_ssl.ssl` true). The server
  (`hostnossl ... reject`) refuses plaintext, and a certificate from an untrusted CA is rejected.
- The translated schema is applied over the verified TLS connection (results above), with INSERT/SELECT/UPDATE/DELETE on translated
  tables.
- `app.db.conn()` still refuses full-app PostgreSQL mode. Porting MMIT's application queries (about 280 files that use SQLite SQL or
  `sqlite3` APIs) is not part of this release.

Release gate: `scripts/build_beta_release.sh` and `scripts/release.sh` now run `tests/test_b84_ci_security.py` before building, so a
`# nosec` comment or other B-84 regression stops the release.
