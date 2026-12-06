# Lightning stores written by the rusqlite 0.31 / SQLite 3.45.0 build

Written from `origin/main` commit `04716690891df03831fde22e553339d5c7955cb8`
(0.3.0-rc26), which used rusqlite 0.31 with bundled SQLite 3.45.0
(libsqlite3-sys 0.28). Tests open copies of these files with the current
build to prove an upgrade keeps existing data.

| File | Written by | Contents |
|---|---|---|
| `ldk_node_data.sqlite` | `ldk_node::io::sqlite_store::SqliteStore` with `SQLITE_DB_FILE_NAME` / `KV_TABLE_NAME` (the node builder's names) | `user_version` 2. Keys: `manager` (written twice; the last value is pattern 7, 9100 bytes), two `monitors` entries, `payments/a1`, one `monitor_updates` entry, and `payments/removed` written then removed. Byte `i` of pattern `p` is `(i * 31 + p * 7) % 251`. Read by `tests/ldk_store_released_db.rs`. |
| `tower_outbox.sqlite` | `tower::outbox::Outbox` | Channel `01..01`: candidate 2 queued to towers `a` and `b` (counterparty `peer` skipped), acked by `a`, sent to `b`; candidate 3 queued to `a`. Read by `tower_outbox_opens_file_written_by_previous_release` in `src/tower/outbox.rs`. |

All values are synthetic test data. Do not regenerate these files from a
newer build: their value is that an older SQLite wrote them.
