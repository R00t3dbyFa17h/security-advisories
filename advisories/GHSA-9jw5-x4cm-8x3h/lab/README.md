# Lab — GHSA-9jw5-x4cm-8x3h (Statamic asset overwrite)

A self-contained Docker lab that installs Statamic with Pro features on, a single file-based `uploader`
role (`access cp` + `upload assets assets`, **no** `edit`), and two seeded assets. Build it on the
vulnerable and the patched version and run the PoC against each.

> Educational / authorized-testing lab. It intentionally installs a version with a published advisory
> (Composer's advisory block is disabled in the build for this reason). Do not expose it.

## Build and run

Vulnerable (6.42.0):

```bash
STATAMIC_VERSION=6.42.0 docker compose up -d --build
python3 ../poc/exploit.py http://127.0.0.1:8000 -u uploader@lab.test -p lab-uploader-pass -a site.js --mode check
```

Patched (6.44.3):

```bash
STATAMIC_VERSION=6.44.3 docker compose up -d --build
python3 ../poc/exploit.py http://127.0.0.1:8000 -u uploader@lab.test -p lab-uploader-pass -a site.js --mode check
```

Seeded users: `admin@lab.test` (super, password `lab-admin-pass`) owns the assets;
`uploader@lab.test` (password `lab-uploader-pass`) has the upload-only role.

## Validated results

Captured from this lab (`run-6.42.0.out`, `run-6.44.3.out`):

| Statamic version | metadata edit (needs `edit`) | upload same name (no option) | `option=overwrite` | PoC verdict |
|---|---|---|---|---|
| **6.42.0** (vulnerable) | HTTP 403 | HTTP 409 | **HTTP 200 (accepted)** | VULNERABLE |
| **6.44.3** (patched) | HTTP 403 | HTTP 409 | HTTP 403 (reupload policy) | not vulnerable |

The two controls (403 on metadata edit, 409 on a plain same-name upload) establish that this user cannot
legitimately change the asset; only `option=overwrite` slips through on the vulnerable build, and the fix
closes exactly that.

## Files

| File | Purpose |
|---|---|
| `Dockerfile` | Statamic image; `STATAMIC_VERSION` build arg selects 6.42.0 / 6.44.3 |
| `docker-compose.yml` | the app (SQLite/flat-file; no external DB needed) |
| `seed.sh` | enables Pro, creates the `uploader` role, two users, and two seeded assets |
| `run-6.42.0.out`, `run-6.44.3.out` | captured PoC runs against each version |
