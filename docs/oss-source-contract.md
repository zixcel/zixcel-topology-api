# OSS source contract: zixcel/zixcel-topology-api

Serve a bounded metadata view of registered service, organization and deployment relationships.

## Responsibility boundary

Own the named reusable integration/data mechanism. Product roles/UI and operational approvals stay with consumers; transport/custody reuse managed Crowsi components where capabilities fit. Planning-only APIs must remain clearly distinguished from implemented external operations.

Same-function managed packages take priority when their actual capabilities fit. Do not add an unrelated dependency merely to connect organizations. Preserve upstream LICENSE/NOTICE and immutable release/history evidence; unused compatibility sources belong in Git history, not the supported API.

## Package ownership

| Manifest | Package | Distribution policy |
| --- | --- | --- |
| `Cargo.toml` | `zixcel-topology-api` | source-only; publish=false |
| `crates/zixcel-topology-observer/Cargo.toml` | `zixcel-topology-observer` | source-only; publish=false |

Manifest versions and publish flags are declarations, not proof of published availability. Public npm exports and Rust implementation/docs belong to the manifests above; generated dist and sibling checkouts are not source-of-truth implementations.

## Source completion criteria

1. The documented purpose, public exports, validators/schema and actual implementation agree. Remove only confirmed-unused aliases, schemas and compatibility adapters after checking consumers; a shared field name does not imply a shared trust responsibility.
2. Runtime and official dependency resolution work from an independent checkout with committed locks. No local sibling artifact, private registry or ambient owner credential is required for the OSS source path.
3. Supported behavior has reproducible examples/playground and functional tests, including invalid input and relevant failure/cancellation/replay/tenant boundaries. A policy-only CI or planning fixture does not prove external effects.
4. CI runs the declared functional acceptance without disguising skipped/unavailable checks as success. Changed public package bytes receive a new reviewed release; immutable old versions are never overwritten.
5. License/NOTICE, security reporting, usage and the actual supported/unsupported scope stay in the owning repository. The owner operates independently of a central private management checkout.
6. Source acceptance, artifact/registry acceptance and production deployment are separate records. This document defines the target; it does not declare unexecuted tests, unreleased APIs or live-account validation completed.

## Existing verification entrypoints

- [.github/workflows/ci.yml](../.github/workflows/ci.yml)
- [.github/workflows/oss-policy.yml](../.github/workflows/oss-policy.yml)

Use the package scripts/owner CI above and the repository README for exact commands. When schema files exist, their canonical validator and consumer must be checked together; deleting a definition on a text search alone is insufficient.

## Acceptance record

Inventory baseline source: `e22bc66bbd9115fc6337a6b723ac79fcfc30e249`. This baseline records observed files and declared interfaces, not a completed audit. Subsequent source changes are accepted at their exact commit with test evidence. Production hosting, account login, secret custody installation and data migration remain outside source-only acceptance.

## Owned source and acceptance map

[oss-source-map.json](oss-source-map.json) is the tracked map of package
interfaces, declared commands, schemas, functional test sources, examples and CI
jobs. It keeps each responsibility attached to its actual physical source owner.
Public exports are supported only within this repository's responsibility boundary;
a filename or schema declaration does not grant product or cloud authority.

| Package | Canonical manifest | Responsibility/interface |
| --- | --- | --- |
| `zixcel-topology-api` | [Cargo.toml](../Cargo.toml) | Metadata-only operational topology API for Zixcel |
| `zixcel-topology-observer` | [crates/zixcel-topology-observer/Cargo.toml](../crates/zixcel-topology-observer/Cargo.toml) | Crowsi-attested local observation boundary for signed Zixcel topology |

For source acceptance, run each applicable functional CI job with the committed
locks from an independent checkout. Match public entrypoints to their test/example
sources in the map; test the relevant invalid input and failure boundary as well as
the normal path. Policy-only, skipped and credential-dependent jobs do not establish
functional coverage. Release jobs establish artifact acceptance only when actually
run at the reviewed commit. A source-only/example repository must not be presented
as a complete external service or a released package.

Schema definitions in the map remain owned by their canonical validator and
consumers. An absent schema file means no separate schema file is declared; it does
not mean the runtime interface has no validation. Do not introduce another common
schema solely to mirror an implementation type.


## Shared Rust policy entry

`OSS policy / repository-policy` checks out the adopted shared source at
[`72e9c2d502122903e8b273ecd0fd3307ff048e05`](https://github.com/zixcel/zixcel-repository-security/commit/72e9c2d502122903e8b273ecd0fd3307ff048e05).
It audits that exact dependency lock with warnings denied, runs the shared
`oss_topology` CLI regression, checks types with Clippy and builds with
Rust 1.97.1 and `--locked`. The entry is
`zixcel-repository-security check-oss-policy --topology-v1 --root ROOT`;
ROOT is this checkout, not the shared source checkout. No binary release or
ambient sibling installation is required. Both checkouts disable persisted
credentials and the job retains only `contents: read`.

The shared corpus has 87 actual permit/deny cases. The transition comparison
retains exit codes and stdout for all cases and exact output for 84. Three
invalid JSON/TOML inputs remain rejected with exit 1 and empty stdout, using
fixed stderr: `Invalid package.json`, `Invalid OSS policy JSON`, and
`Invalid manifest TOML`. See the pinned shared
[diagnostic contract](https://github.com/zixcel/zixcel-repository-security/blob/72e9c2d502122903e8b273ecd0fd3307ff048e05/docs/topology-policy-diagnostics.md).
Other semantic diagnostics and the existing Apache-2.0, root-manifest and
tracked-artifact exception behavior stay unchanged. The Python policy checker,
its tests and its dedicated mypy requirements are replaced by that shared Rust
entry; other Python uses and artifact exclusions remain outside this change.

The product workspace workflow and Cargo dependencies remain independent and
unchanged. Policy acceptance does not imply a successful product audit, hosted
CI, package release or deployment. The ten-minute shared policy job budget and
public checkout/download path require verification by the exact hosted run.
