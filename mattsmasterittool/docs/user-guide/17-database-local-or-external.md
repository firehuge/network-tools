# Local or external database

By default MMIT stores its data in a local SQLite database in its data directory. This needs no separate database server. SQLCipher is an opt-in choice that encrypts that local database. PostgreSQL is prepared but is not yet a runtime database for the app. This chapter explains where the data lives, how to choose each option, and how to move the data directory to another disk.

## Where the data lives

- The database file is set by `ITOPS_DB`. The stock systemd unit sets it to the `data/itops.db` file inside the install folder, which is `/opt/mmit` by default.
- The data directory is the folder that holds the database file. MMIT keeps its other state there too: the session secret, the key ring, uploaded evidence and attachments, and backups.
- `MMIT_KEY_DIR` can put the key ring in a different folder. If it is not set, the key ring stays in the data directory.
- SQLite runs in WAL mode. While MMIT is running, the database can have two companion files next to it, `itops.db-wal` and `itops.db-shm`. A file copy of the database alone can miss changes that are still in the WAL file. Use the backup page, or stop MMIT before copying all three files.

| Variable | Default | What it does |
|---|---|---|
| `ITOPS_DB` | `data/itops.db` in the app folder | Path of the SQLite database file. Its folder is the data directory |
| `MMIT_KEY_DIR` | the data directory | Folder for the key ring |
| `MMIT_DB_ENGINE` | unset (SQLite) | `sqlite`, `sqlcipher` or `postgresql` |
| `MMIT_DB_KEY` | unset | SQLCipher passphrase |
| `MMIT_DB_KEY_FILE` | unset | File that holds the SQLCipher passphrase |
| `MMIT_DB_DSN` | unset | PostgreSQL connection string, used only by the validation tool |

## SQLite (default)

Nothing needs to be configured. Leave `MMIT_DB_ENGINE` unset.

To check the database file while MMIT is stopped, or on a copy:

```bash
sqlite3 /opt/mmit/data/itops.db "PRAGMA quick_check;"
```

The result is `ok` when the file is sound. The upgrade script runs the longer `PRAGMA integrity_check;` before and after an upgrade.

SQLite is a single-server database. Keep the data directory on a local disk. Do not put it on a network file share that several servers mount, because SQLite locking is not reliable there.

## SQLCipher

SQLCipher encrypts the database pages. It is opt-in and meant for a single server.

1. Install a SQLCipher driver in the MMIT virtual environment, for example `sqlcipher3`.
2. Put the database passphrase in `MMIT_DB_KEY`, or put it in a file readable only by the MMIT service user and set `MMIT_DB_KEY_FILE` to that file.
3. Set `MMIT_DB_ENGINE=sqlcipher` in the service environment, for example in a systemd drop-in.
4. Restart MMIT and check **Admin > System > Diagnostics**.

If the driver is missing, or no passphrase is set, MMIT refuses to start with a message that names the missing piece. The passphrase is never logged or shown.

An existing plain SQLite database is not converted just by setting the variable. Take a backup first, and test the change on a copy.

## PostgreSQL over TLS

MMIT can validate a PostgreSQL connection string and check how far its schema is from PostgreSQL, but it does not yet serve application data from PostgreSQL. If `MMIT_DB_ENGINE=postgresql` is set, MMIT refuses to start and tells you to unset it. The connection string must use TLS with certificate verification (`sslmode=verify-full`).

To check a PostgreSQL server without changing the running app:

```bash
python -m app.db_backend --validate-pg
```

Separately, **Admin > System > Backup and restore** has a **PostgreSQL mirror URL**. After each backup, MMIT can copy the database into a PostgreSQL schema as a reporting or off-box disaster-recovery copy. The mirror is a copy. MMIT does not read from it.

## Local or external storage

- **Local disk (default).** Code, virtual environment and data directory are on the server's own disk. This is the supported layout for one server.
- **Separate local disk or volume.** You can put the data directory on another local disk, for example an encrypted volume. Point `ITOPS_DB` at a file on that disk in the systemd unit, make sure the `mmit` user owns the folder, and add the folder to `ReadWritePaths` in the unit, because the stock unit allows writes only to the install folder's `data` directory. Stop MMIT, copy the data directory, then start MMIT and check `/login` and `PRAGMA quick_check`.
- **External database server.** Not available in this beta, because PostgreSQL is not yet a runtime backend. See the high availability chapter.

Moving the data directory is design guidance for storage layout. Test it on a copy of your server before you rely on it.
