# Step 200 — "registration default true" (Conduit `9ec8b7f`)

Source: [`timokoesters/conduit@9ec8b7f`](https://github.com/timokoesters/conduit/commit/9ec8b7f) (2021-08-31)

## Status: NO-OP — config/docs only, nothing to port

Upstream touches only deployment docs/example tomls plus one serde default in
`src/database.rs`. The code hunk contradicts its own title: it changes
`allow_registration` from `#[serde(default = "true_fn")]` to
`#[serde(default = "false_fn")]` (verified against both sides of the commit).
This base has no `allow_registration` gate at all — registration is always
allowed — so there is no behavior to translate.

The prior claim that this snapshot "translates" the change was incorrect:
this directory contains no registration-gate code at all.
