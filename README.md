# osv-bloom

A small, cron-refreshed bloom filter of `(npm package name, version key)` pairs drawn from OSV `MAL-*` advisories — the malicious-package archive at <https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip>.

Built so package managers (initially [aube](https://github.com/endevco/aube)) can probe every lockfile entry on every install for ~free, then escalate to OSV's live `/v1/querybatch` only on a bloom hit. The v2 filter flags about `0.03%` of packages falsely, so a typical lockfile of ~1000 packages usually triggers no live-API call unless it contains a version an advisory covers.

## Consume

Served via GitHub Pages — no binary artifacts live in git. The
[`refresh` workflow](./.github/workflows/refresh.yml) rebuilds the
filter every 10 minutes and re-deploys the site.

Two formats are published side by side from the same OSV snapshot:

| format | filter | manifest | keys |
|--------|--------|----------|------|
| v2 (recommended) | `filter-v2.bin` | `manifest-v2.json` | exact version for listed versions, bucket for ranges |
| v1 | `filter.bin` | `manifest.json` | bucket for everything |

v1 flags every release in the same major as a malicious one, so a clean
`debug@4.4.1` hits because `debug@4.4.2` was compromised. v2 keys
`debug@4.4.2` by its exact version, so only that release hits. v1 stays
published unchanged for readers that only understand it.

URLs (CDN-cached, `If-None-Match` for change detection):

```
https://endevco.github.io/osv-bloom/filter-v2.bin
https://endevco.github.io/osv-bloom/manifest-v2.json
https://endevco.github.io/osv-bloom/filter.bin
https://endevco.github.io/osv-bloom/manifest.json
```

Rust consumers can depend on the reader crate directly:

```toml
[dependencies]
osv-bloom = { git = "https://github.com/endevco/osv-bloom" }
```

```rust
use osv_bloom::Bloom;

let bytes = std::fs::read("filter-v2.bin")?;
let bloom = Bloom::decode(&bytes)?;

// evil-pkg@1.2.3; pass the prerelease (e.g. "beta.1") as the last argument
if bloom.contains_version("evil-pkg", 1, 2, 3, "") {
    // probable hit — escalate to OSV live API for the exact (name, version)
}
```

`contains_version` probes every key that can cover the version in the
filter's format (exact key on v2, bucket, wildcard), so the same call
works on v1 and v2 files.

## Refresh cadence

GitHub Actions cron runs every 10 minutes. The workflow re-downloads `all.zip`, rebuilds the entry set, and re-deploys the Pages site. Most ticks redeploy a byte-identical filter; clients short-circuit via `manifest.set_digest_sha256` so the bloom is only re-downloaded when the underlying entry set actually changed.

## Detection latency

osv-bloom is a **post-disclosure** defence. The filter only contains packages OSV has already published as `MAL-*`. Observed lag between a malicious npm publish and the corresponding `MAL-*` entry landing in OSV's `all.zip` is on the order of hours to ~1 day (e.g. ~24 h for the [TanStack 2026-05-11 incident](https://tanstack.com/blog/npm-supply-chain-compromise-postmortem)). Within that window osv-bloom returns clean — same as querying OSV's live API would.

The 10-minute refresh cadence keeps the published filter in lockstep with whatever OSV currently exposes; it does not shorten OSV's own ingestion latency.

For staleness monitoring, consumers can compare `manifest.newest_mal_modified` (the max `modified` timestamp across all consumed advisories) against `built_at_unix` — if `newest_mal_modified` stops advancing while `built_at` keeps ticking, the upstream OSV feed is the bottleneck, not this filter.

## Key encoding

### v2 (`filter-v2.bin`)

For each `affected[]` in a `MAL-*.json` with `package.ecosystem == "npm"`, emit the union of:

1. For each entry of `affected.versions[]`:
   - strict semver (after trimming and dropping a leading `v`) → the exact key `"=<major>.<minor>.<patch>[-<prerelease>]"`, e.g. `"=4.4.2"`. Build metadata is dropped, as npm drops it on publish.
   - parses only leniently (`"1.2"`, `"1.2.3.4"`) → that version's bucket.
   - does not parse → `"*"`.
2. For each `affected.ranges[]`, sort its events by version and walk them as OSV evaluates a range: `introduced` opens an interval, `fixed` / `last_affected` closes it. Each closed interval adds every bucket from its `introduced` to its closing version, inclusive. The `fixed` version's bucket is kept because its prereleases sort below it and so are inside the range. The range is keyed `"*"` instead when:
   - it is not `SEMVER` or `ECOSYSTEM` (e.g. `GIT`),
   - `introduced` is `"0"`, or any event version does not parse,
   - an interval is still open after the last event (affected up to the newest release), or none ever opens,
   - it crosses from `0.x` into `1.x`+ (the `0.x` minors have no upper bound), or spans more than 64 buckets.
3. If neither produced a key, `"*"`.

A reader probes three keys per `(name, version)`: the exact key, the bucket, and `"*"`. Any hit is a probable match. So every listed version hits through its exact key, every version in a range through its bucket or `"*"`, and other releases of a package whose advisories only list versions miss.

Unlike v1, v2 reads ranges even when `versions[]` is set (OSV counts a version as affected if either matches), and keys open-ended ranges such as `introduced: "1.2.2"` with no `fixed` as `"*"`, where v1 only flagged the `introduced` major.

### v1 (`filter.bin`)

For each `affected[]` in a `MAL-*.json`:

1. Skip if `package.ecosystem != "npm"`.
2. If `affected.versions[]` is populated (typical for malicious uploads), parse each as semver and emit one bucket per version.
3. Else walk `affected.ranges[].events[]`:
   - `introduced: "0"` → emit the wildcard bucket `"*"` (matches any version of this package).
   - `introduced: "<semver>"` → emit that version's bucket.
   - `last_affected` → emit that bucket too (defensive).
4. If nothing parsed, emit `"*"`.

A reader probes two keys per `(name, version)`: the bucket and `"*"`.

### Buckets

Bucket encoding (both formats):

| version            | bucket |
|--------------------|--------|
| `1.2.3`            | `"1"`  |
| `3.7.0`            | `"3"`  |
| `0.3.7`            | `"0.3"` |
| `0.0.1`            | `"0.0"` |
| _any version_      | `"*"`  |

Pre-1.0 packages bucket by `0.<minor>` because semver allows breaking changes between minors below 1.0 — bucketing by `0` alone would false-positive every install of any 0.x package that ever had a vuln.

## Wire format (v1 and v2)

Little-endian. 64-byte header + bitset. v1 and v2 share the layout and the seed; only the `format_version` field and the inserted keys differ.

```text
offset  size  field
0       4     magic = b"OSVB"
4       4     format_version (u32) = 1 or 2
8       8     m  (u64) — bit count
16      4     k  (u32) — hash count
20      4     n  (u32) — entries inserted
24      8     built_at_unix_seconds (u64)
32      32    seed (BLAKE3 keyed-hash key)
64      ceil(m/8)  bitset (LE bit order: bit i of byte j is mask `1 << (i % 8)`, byte j = i / 8)
```

Hashing: keyed BLAKE3 over `name || 0x00 || key`, where `key` is a bucket, `"*"`, or (v2) an exact key. The 32-byte digest is split into `h1 = u64::from_le_bytes(d[0..8])` and `h2 = u64::from_le_bytes(d[8..16])`. Bit indices are `(h1 + i*h2) mod m` for `i in 0..k` ([Kirsch–Mitzenmacher double hashing](https://www.eecs.harvard.edu/~michaelm/postscripts/rsa2008.pdf)).

The seed is deterministic and public (`blake3::hash(b"osv-bloom v1 deterministic seed")`); bloom hashing is not a cryptographic operation. If the seed ever needs to change, bump `format_version` — every deployed client has to refetch anyway.

## Output is deterministic

For a given input set the bitset bytes are byte-identical across runs (constant seed + sorted-deduped entry list). Only the `built_at_unix_seconds` field inside the 64-byte header changes every run, so clients use `manifest.set_digest_sha256` (or `manifest-v2.json`'s) — computed over the sorted entry set, timestamp-free — to decide whether to re-download.

## Sizing

At the OSV state of 2026-12-16 (225,783 MAL-* advisories):

| format | entries | target FPR per key | `m` | `k` | size |
|--------|---------|--------------------|-----|-----|------|
| v1 | 231,831 | 0.1% | 3.33M bits | 10 | 416,711 bytes |
| v2 | 267,359 | 0.01% | 5.13M bits | 13 | 640,727 bytes |

v2 has more entries because a package with several listed versions gets one exact key per version instead of one bucket. It also targets a 10x lower false-positive rate per key: a v2 reader probes three keys per package instead of two, and once clean releases of once-compromised packages stop hitting, false positives are most of what a reader still escalates to the live API. Measured over 1,000,000 synthetic package names, v1 flags 0.196% of packages and v2 0.030%.

Size grows linearly with entry count. Headroom is fine — even a 1M-entry v2 world is ~2.4 MB.

## Build locally

```sh
cargo run --release -p osv-bloom-build -- --out-dir dist
```

Takes ~30s on a typical laptop, mostly downloading the 200 MB OSV zip.

## License

MIT.
