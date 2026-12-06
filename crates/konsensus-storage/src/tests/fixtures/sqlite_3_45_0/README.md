# Node database written by the sqlx 0.8.0 / SQLite 3.45.0 build

Written from `origin/main` commit `04716690891df03831fde22e553339d5c7955cb8`
(0.3.0-rc26), which used sqlx 0.8.0 with bundled SQLite 3.45.0
(libsqlite3-sys 0.28). `released_db_compat.rs` opens copies of these files
with the current build to prove an upgrade keeps existing databases.

| File | Contents |
|---|---|
| `node.sqlite` | `SqliteStorage::open` (all migrations through 043), then three messages, one peer, one room with a member, and one prepared outbox operation, all tagged `clean`. WAL checkpointed before close, so the file stands alone. |
| `node-wal.sqlite` + `node-wal.sqlite-wal` | Same writes tagged `wal`, after a checkpoint of the migrations. The two files were copied while the pool was still open, so the rows exist only in the WAL, as after a crash. |

Messages: kind 1, sender `[0x11; 32]`, recipient node `[0x22; 32]`,
ciphertext `"<tag> message <i>"`, timestamp `1765000000000 + i * 1000`,
payment hash `[i + 1; 32]`, preimage `[i + 9; 32]`, amount `1000 + i` msat.
Room id `33333333-3333-4333-8333-333333333333`; outbox operation `<tag>-op`.
All values are synthetic test data.

Do not regenerate these files from a newer build: their value is that an
older SQLite wrote them.
