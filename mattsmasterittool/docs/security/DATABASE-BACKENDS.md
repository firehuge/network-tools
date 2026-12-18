# MMIT database backends (B-87)

MMIT stores its data in a single SQLite database by default. This page describes the default, the opt-in SQLCipher backend, and the
PostgreSQL-over-TLS preparation path. Nothing on this page changes a default install: when `MMIT_DB_ENGINE` is unset, MMIT uses plain
SQLite exactly as before.

| Engine (`MMIT_DB_ENGINE`) | Status in this release | Encryption at rest | Transport |
|---|---|---|---|
| `sqlite` (default, or unset) | Supported, zero-config | None at the database layer; use host volume encryption (LUKS, cloud volume encryption) | Not applicable (local file) |
| `sqlcipher` | Opt-in, single node; needs the optional `sqlcipher3` or `pysqlcipher3` driver | SQLCipher AES-256 over the whole database file (cipher compatibility 4) | Not applicable (local file) |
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
- Backup, restore and key-rotation helpers that open the file with plain `sqlite3` (self-backup snapshots, key vault re-encryption)
  are not yet SQLCipher-aware; treat SQLCipher as a lab/evaluation option until those paths are updated.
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

Current findings on this release: 624 schema objects (449 tables, 117 indexes, 57 triggers, 1 view) and 61 dialect gaps:
57 triggers and 1 view whose bodies use SQLite syntax, the FTS5 full-text virtual table, and its 2 FTS5 shadow tables declared
WITHOUT ROWID. The ordinary tables and indexes translate. The query layer is not ready:
`runtime_ready` is `false` until a query translation or rewrite layer exists.

## API v1 stability

`tests/snapshots/api_v1_contract.json` locks every documented `/api/v1/*` operation (method, required scopes, parameters including
`limit`/`page`/`after_id` pagination, and response fields). `tests/test_api_contract.py` fails on removed or renamed routes,
incompatible scope changes, lost pagination, and removed or renamed response fields. Additive routes, optional parameters and fields pass.
After a deliberate, reviewed addition, refresh the baseline with `python tests/api_contract_snapshot.py --update-snapshot`
(or `MMIT_UPDATE_API_SNAPSHOT=1`).
