# GHSA-9jw5-x4cm-8x3h — "Upload assets" permission alone lets a Control Panel user overwrite existing assets (Statamic CMS)

**Summary:** Statamic's Control Panel asset upload endpoint, when given `option=overwrite`, authorizes
only the `store` ability ("upload *container* assets") and then re-uploads over an **existing** asset.
Statamic's own policy for re-uploading an asset (`AssetPolicy::reupload`) requires both `edit` **and**
`store`. A Control Panel user who is permitted only to upload new files can therefore replace the
contents of any existing same-extension asset in that container — a missing-authorization /
wrong-ability-checked issue (CWE-863).

| | |
|---|---|
| **GHSA** | [GHSA-9jw5-x4cm-8x3h](https://github.com/statamic/cms/security/advisories/GHSA-9jw5-x4cm-8x3h) |
| **CVE** | pending (GitHub-assigned; this advisory predates CVE publication) |
| **Vendor / Product** | Wilderborn — Statamic CMS (`statamic/cms`) |
| **Affected versions** | **>= 5.32.0, < 5.74.8** and **6.x < 6.44.3** |
| **Fixed in** | **5.74.8** and **6.44.3** |
| **Vulnerability type** | Incorrect Authorization (CWE-863) |
| **CVSS v3.1 (vendor)** | **4.3 (Medium)** — `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N` |
| **Attack vector** | Authenticated Control Panel user whose only asset ability is "upload" |
| **Impact** | Silent replacement of published assets (JS, PDF, images) the user cannot edit, rename or delete |
| **Discovery method** | Source-code audit — comparing the overwrite path to its own `reupload` policy and sibling handlers |
| **Researcher** | Nicholas Mullenski ([`@R00t3dbyFa17h`](https://github.com/R00t3dbyFa17h) · `K70n0s510`) |

## Description

Statamic's Control Panel exposes `POST /cp/assets` for uploading files into an asset container. The
request may carry `option=overwrite`, which replaces an existing asset instead of rejecting a name
clash.

In `Statamic\Http\Controllers\CP\Assets\AssetsController::store()` the only authorization check is:

```php
$this->authorize('store', [AssetContract::class, $container]);   // the "upload {container} assets" ability
```

When `option=overwrite` is present, the "file already exists" validator is skipped and the controller
resolves the **existing** asset and re-uploads over it:

```php
$asset = $container->asset($path) ?? $container->makeAsset($path);
$request->option === 'overwrite'
    ? $asset->reupload(new UploadedReplacementFile($file))
    : $asset->upload($file);
```

But Statamic's own policy says re-uploading an existing asset requires **edit and store**:

```php
// Statamic\Policies\AssetPolicy
public function reupload($user, $container) { return $this->edit(...) && $this->store(...); }
```

Every sibling path that re-uploads enforces that policy — the `reupload_asset` action
(`Actions\ReuploadAsset` → `can('reupload', $asset)`), cropping with `replace=true`
(`AssetsController::crop()` → `authorize('reupload', $asset)`), and metadata edits
(`AssetsController::update()` → `authorize('edit', $asset)`). Only the `store()` overwrite path checks
the wrong (weaker) ability.

![The overwrite path checks only `store`, while every sibling re-upload path requires `edit`+`store`.](images/01-wrong-ability.png)

## Impact

A Control Panel user whose role grants only `access cp` + `upload {container} assets` — a role meant
to let someone add new files — can silently replace the **contents** of any existing asset of the same
extension in that container, in any folder, and without even the "view assets" permission. The asset's
id, URL, alt text and every content reference stay the same, so the substitution is invisible to editors
who rely on those references. The original file is destroyed.

Where a site serves JavaScript, CSS, or documents from an asset container (a common pattern), replacing
such a file changes what every visitor — including signed-in administrators — receives from the site's
own origin. That secondary consequence depends on the deployment and is not part of the base score.

## Proof of Concept

A dependency-free reproducer and a two-image lab (vulnerable 6.42.0 / patched 6.44.3) are in
[`poc/`](poc/) and [`lab/`](lab/). The default `check` mode is **non-destructive** — it re-uploads the
asset's *current* bytes, so a vulnerable server returns HTTP 200 without any content change:

```console
$ python3 poc/exploit.py http://127.0.0.1:8000 -u uploader@lab.test -p '<pass>' -a site.js --mode check
[*] logging in to the Control Panel as uploader@lab.test
[+] logged in
[*] current site.js: 42 bytes, sha256 3416c1f60590cfb7...
[*] control: edit the asset's metadata (needs 'edit') -> HTTP 403 (user cannot edit this asset, as expected)
[*] control: upload same name without option -> HTTP 409 (file exists)
[+] VULNERABLE: option=overwrite accepted (HTTP 200) for a user who cannot edit the asset
```

`--mode exploit -f <file>` demonstrates the actual overwrite and verifies the served bytes changed.
Against a patched build the overwrite is refused (HTTP 403). A full narrative walk-through, with the
sibling-handler controls, is in [WRITEUP.md](WRITEUP.md).

## Affected products / versions

| Package | Affected | Fixed |
|---|---|---|
| `statamic/cms` | 5.32.0 – 5.74.7 | 5.74.8 |
| `statamic/cms` | 6.0 – 6.44.2 | 6.44.3 |

The `option=overwrite` behavior was introduced in [statamic/cms#10959](https://github.com/statamic/cms/pull/10959)
(5.x). Multi-user roles require Statamic Pro.

## The fix (5.74.8 / 6.44.3)

The overwrite path now authorizes the `reupload` ability (edit + store) when it is replacing an existing
asset, matching the sibling re-upload handlers and the documented permission model.

## Timeline (coordinated disclosure)

| Date (2026) | Event |
|---|---|
| Nov 18 | Reported to Statamic via GitHub private vulnerability reporting, with a PoC |
| Dec 10 | Vendor accepted the report (Moderate) |
| Dec 11 | **Fixed in 5.74.8 / 6.44.3**; advisory **GHSA-9jw5-x4cm-8x3h** published; reporter credited |

## References

- GitHub Security Advisory: https://github.com/statamic/cms/security/advisories/GHSA-9jw5-x4cm-8x3h
- GitHub Advisory Database: https://github.com/advisories/GHSA-9jw5-x4cm-8x3h
- Fixed releases: [`v5.74.8`](https://github.com/statamic/cms/releases/tag/v5.74.8) · [`v6.44.3`](https://github.com/statamic/cms/releases/tag/v6.44.3)
- Overwrite option introduced: https://github.com/statamic/cms/pull/10959

## Credit

Discovered and reported by **Nicholas Mullenski** (`@R00t3dbyFa17h` / `K70n0s510`) through source-code
audit and coordinated disclosure.
