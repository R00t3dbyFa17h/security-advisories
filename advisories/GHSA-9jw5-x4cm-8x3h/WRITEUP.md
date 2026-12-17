# When "upload" quietly means "overwrite": GHSA-9jw5-x4cm-8x3h (Statamic CMS)

This is a small, clean access-control bug with a useful lesson behind it. It was found the way a lot of
authorization bugs are found: by taking one operation and comparing the permission the code *checks*
against the permission the application's own policy *says* it needs — and noticing they disagree.

## The target

Statamic is a flat-file-first Laravel CMS with a Control Panel (CP) for editors. Like any multi-user
admin surface, it has a permission model: roles grant abilities, and handlers are supposed to authorize
the right ability before acting. Statamic Pro adds the roles and multiple users that make this matter.

Asset management is a good place to look, because "upload a file" and "change an existing file" feel
similar to a user but are very different trust decisions. Uploading a *new* file is low-risk. Replacing
the *contents* of a file that is already published — one that other people link to — is not.

## The habit: check the ability against the policy

Statamic's CP uploads assets through `POST /cp/assets`, handled by
`Statamic\Http\Controllers\CP\Assets\AssetsController::store()`. The request can include
`option=overwrite`, which replaces an existing asset instead of rejecting a name clash. That option was
added later, in [PR #10959](https://github.com/statamic/cms/pull/10959), described as "the same behavior
as the reupload asset action."

So I asked the obvious question: does the overwrite path require the same permission as the reupload
action it mimics?

The controller authorizes exactly one ability:

```php
$this->authorize('store', [AssetContract::class, $container]);   // "upload {container} assets"
```

and then, when `option=overwrite` is set, skips the "already exists" validator and re-uploads over the
existing asset:

```php
$asset = $container->asset($path) ?? $container->makeAsset($path);
$request->option === 'overwrite'
    ? $asset->reupload(new UploadedReplacementFile($file))
    : $asset->upload($file);
```

Now the policy. Statamic defines, in its own `AssetPolicy`, what re-uploading requires:

```php
public function reupload($user, $container) { return $this->edit(...) && $this->store(...); }
```

**edit AND store.** The overwrite path checks only `store`. That is the whole bug: the handler checks a
weaker ability than the operation it performs requires, so a user who may only *upload new files* can
*overwrite existing ones.* In CWE terms this is CWE-863, incorrect authorization — the check runs, it just
authorizes a state it should have excluded.

![The overwrite branch checks `store`; the policy for the same operation requires `edit` + `store`.](images/01-wrong-ability.png)

## Confirm with the siblings

A single mismatched check could be the intended design. What makes this a clear bug is that *every other*
re-upload entry point in Statamic enforces the policy correctly:

- the **reupload_asset action** (`Actions\ReuploadAsset`) checks `can('reupload', $asset)`;
- **cropping with `replace=true`** (`AssetsController::crop()`) checks `authorize('reupload', $asset)`;
- **editing metadata** (`AssetsController::update()`) checks `authorize('edit', $asset)`.

Only the `store()` overwrite branch is the odd one out. When three siblings enforce a rule and one
doesn't, the one that doesn't is a mistake, not a design.

## Prove it on a real install

I built a Statamic Pro lab with file-based users and one role, `uploader`, granting only
`access cp` + `upload assets assets` (and a second role without even `view`, to test that too). Then I
ran a three-part differential as that user against a `site.js` published by the super admin:

- **Control A — edit metadata** (needs `edit`): `PATCH /cp/assets/{id}` → **403**. The user genuinely
  cannot edit this asset.
- **Control B — upload same name, no option** (the normal collision): `POST /cp/assets` → **409**, file
  unchanged.
- **The bug — same upload plus `option=overwrite`**: `POST /cp/assets` → **200**, and the bytes served at
  `/assets/site.js` now equal the attacker's file.

Controls A and B establish that this user has no right to change the asset and that the server knows it.
The overwrite request, identical to Control B except for the one flag, succeeds anyway. I reproduced it in
a folder (`docs/pricelist.pdf`), and with the role that lacks `view` entirely, to show neither depth nor
visibility is required.

The included `exploit.py` runs the same controls automatically. Its default `check` mode is careful:
rather than trashing a file, it downloads the asset's *current* bytes and re-uploads them unchanged, so a
vulnerable server answers 200 without any content actually changing — a safe way to confirm the flaw.

## Impact, stated honestly

A role meant for "let this person add files" becomes "let this person replace any file." The asset id,
URL, alt text and every reference stay identical, so the swap is invisible to editors. The original
content is destroyed. Where a site serves JS, CSS or documents out of an asset container — common in
Statamic — replacing one changes what visitors and signed-in admins receive from the site's own origin;
that onward consequence depends on the site and is not part of the base score. Statamic rated it
**Moderate (4.3)**, which is fair: it needs an authenticated low-privilege CP user, and the direct impact
is integrity of assets.

## The fix

Statamic 5.74.8 / 6.44.3 makes the overwrite branch authorize the `reupload` ability (edit + store), so
it matches its own policy and its sibling handlers.

## Takeaways

- When a feature says it behaves "like" another feature, check that it **authorizes** like it too.
- The application's own policy object is the oracle: compare *checked ability* vs *required ability* and
  the bug names itself.
- Reading the **sibling handlers** turns "maybe this is intended" into "three of four agree, so the fourth
  is wrong" — which is what makes an access-control report convincing.

## Coordinated disclosure

Reported to Statamic via GitHub private vulnerability reporting on 2026-11-18 with a PoC; accepted
2026-12-10; fixed and published as **GHSA-9jw5-x4cm-8x3h** in 5.74.8 / 6.44.3 on 2026-12-11, with credit.

*— Nicholas Mullenski (`@R00t3dbyFa17h` / `K70n0s510`)*
