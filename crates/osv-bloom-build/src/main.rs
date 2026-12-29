//! Downloads OSV's npm vulnerability dump, extracts the `MAL-*`
//! advisories, and writes two filters side by side:
//!
//! - `filter.bin` + `manifest.json` — format v1, bucket keys only.
//! - `filter-v2.bin` + `manifest-v2.json` — format v2, exact-version
//!   keys for listed versions and bucket keys for ranges.
//!
//! Output is deterministic for a given input set: a constant seed
//! and sorted-and-deduped entry list mean the workflow only commits
//! when the underlying set of keys actually changed.

use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::Parser;
use jdx_err::{Context, Mode, PanicHook, Renderer, Result, bail, err};
use osv_bloom::{
    Bloom, FORMAT_VERSION_V1, FORMAT_VERSION_V2, WILDCARD_BUCKET, bucket, default_seed, exact_key,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const OSV_NPM_ZIP_URL: &str = "https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip";

/// v1 target false-positive rate per probed key. At ~232k entries
/// this produces ~3.3M bits / ~417 KB.
const TARGET_FPR_V1: f64 = 0.001;

/// v2 target false-positive rate per probed key. Tighter than v1: a
/// reader probes three keys per package instead of two, and once clean
/// releases stop hitting, false positives are most of what a reader
/// still sends to the live API, each a round trip an install waits on.
/// At ~267k entries this produces ~5.1M bits / ~640 KB.
const TARGET_FPR_V2: f64 = 0.0001;

/// A bounded range that spans more buckets than this is keyed by the
/// wildcard instead. Real MAL ranges span one or two buckets.
const MAX_RANGE_BUCKETS: u64 = 64;

/// Hard cap on the OSV zip download size. The live `npm/all.zip` is
/// ~200 MB as of this writing; 1 GiB gives ~5x headroom while
/// preventing an unbounded buffer from a hostile origin.
const MAX_DOWNLOAD_BYTES: u64 = 1 << 30;

/// Hard cap on each decompressed JSON advisory. Real entries are
/// single-digit kilobytes; 1 MiB is a comfortable ceiling that
/// neutralises decompression-bomb individual entries.
const MAX_ENTRY_BYTES: u64 = 1 << 20;

/// Overall HTTP timeout for the OSV download. reqwest applies this
/// end-to-end (connect, send, and the full body read), so it must be
/// wide enough to pull the ~200 MB zip over a slow CI link while still
/// firing before the 10-minute job-level timeout.
const HTTP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(540);

/// Minimum number of entries we expect from a healthy OSV dump. If
/// the build produces fewer than this, something is wrong upstream
/// (schema change, empty zip, all-malformed JSON) and we refuse to
/// deploy rather than silently ship a filter that suppresses every
/// live-API escalation. Set well below current real value (~216k).
const MIN_ENTRIES: usize = 1_000;

#[derive(Parser)]
#[command(version, about)]
struct Args {
    /// Directory to write `filter.bin` and `manifest.json` into.
    #[arg(long, default_value = "dist")]
    out_dir: PathBuf,

    /// Override OSV download URL (used in tests/CI dry-runs).
    #[arg(long, default_value = OSV_NPM_ZIP_URL)]
    osv_url: String,
}

#[derive(Debug, Deserialize)]
struct Advisory {
    id: String,
    #[serde(default)]
    withdrawn: Option<String>,
    #[serde(default)]
    modified: Option<String>,
    #[serde(default)]
    affected: Vec<Affected>,
}

#[derive(Debug, Deserialize)]
struct Affected {
    package: Package,
    #[serde(default)]
    versions: Vec<String>,
    #[serde(default)]
    ranges: Vec<Range>,
}

#[derive(Debug, Deserialize)]
struct Package {
    #[serde(default)]
    name: String,
    #[serde(default)]
    ecosystem: String,
}

#[derive(Debug, Deserialize, Default)]
struct Range {
    /// `SEMVER`, `ECOSYSTEM` or `GIT`. Only v2 reads it, and a value
    /// that is not a string reads as empty (keyed by the wildcard)
    /// rather than dropping the whole advisory from both formats.
    #[serde(rename = "type", default, deserialize_with = "lenient_string")]
    kind: String,
    #[serde(default)]
    events: Vec<Event>,
}

/// One range event. `introduced` and `last_affected` read a missing
/// field as `None` and a present `null` as `Some(None)`: v1 treats both
/// as absent (see [`Event::introduced`]), v2 keys a range with an
/// explicit `null` by the wildcard.
#[derive(Debug, Deserialize, Default)]
struct Event {
    #[serde(default, deserialize_with = "present_opt_string")]
    introduced: Option<Option<String>>,
    /// First unaffected version. Only v2 reads it. Kept as raw JSON so
    /// a value that is not a string neither drops the whole advisory
    /// from both formats nor goes unnoticed: v2 keys that range by the
    /// wildcard. A present `null` is `Some(Value::Null)`, not a
    /// missing field.
    #[serde(default, deserialize_with = "present_json")]
    fixed: Option<serde_json::Value>,
    #[serde(default, deserialize_with = "present_opt_string")]
    last_affected: Option<Option<String>>,
}

impl Event {
    /// `introduced` with a `null` read as absent, as v1 always has.
    fn introduced(&self) -> Option<&str> {
        self.introduced.as_ref()?.as_deref()
    }

    /// `last_affected` with a `null` read as absent, as v1 always has.
    fn last_affected(&self) -> Option<&str> {
        self.last_affected.as_ref()?.as_deref()
    }

    /// Whether `introduced` or `last_affected` is an explicit `null`.
    fn has_null_bound(&self) -> bool {
        matches!(self.introduced, Some(None)) || matches!(self.last_affected, Some(None))
    }
}

/// A string or `null` as `Some`; a missing field (via
/// `#[serde(default)]`) is `None`. Any other JSON type is still an
/// error, as it was when these fields were plain `Option<String>`.
fn present_opt_string<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<Option<String>>, D::Error> {
    Option::<String>::deserialize(d).map(Some)
}

/// Any JSON value, `null` included, as `Some`. Only a missing field
/// (via `#[serde(default)]`) is `None`.
fn present_json<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<serde_json::Value>, D::Error> {
    serde_json::Value::deserialize(d).map(Some)
}

/// A JSON string, or `""` for any other JSON value.
fn lenient_string<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    Ok(match serde_json::Value::deserialize(d)? {
        serde_json::Value::String(s) => s,
        _ => String::new(),
    })
}

#[derive(Debug, Serialize)]
struct Manifest {
    format_version: u32,
    built_at_unix: u64,
    built_at_rfc3339: String,
    entry_count: u32,
    advisory_count: u32,
    bloom_m_bits: u64,
    bloom_k_hashes: u32,
    bloom_byte_len: usize,
    set_digest_sha256: String,
    filter_sha256: String,
    target_fpr: f64,
    source_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    newest_mal_modified: Option<String>,
}

fn main() -> ExitCode {
    PanicHook::new()
        .app("osv-bloom-build", env!("CARGO_PKG_VERSION"))
        .issues_url("https://github.com/endevco/osv-bloom/issues")
        .install();

    let renderer = Renderer::new()
        .mode(Mode::Friendly)
        .footer(format!("Version: {}", env!("CARGO_PKG_VERSION")));

    renderer.handle_exit(run())
}

fn run() -> Result<()> {
    let args = Args::parse();
    fs::create_dir_all(&args.out_dir)
        .with_context(|| format!("create out dir {}", args.out_dir.display()))?;

    eprintln!("downloading {}", args.osv_url);
    let zip_bytes = download(&args.osv_url)?;
    eprintln!("downloaded {} bytes", zip_bytes.len());

    let stats = extract_entries(&zip_bytes)?;
    eprintln!(
        "extracted {} v1 and {} v2 unique (name, key) pairs from {} MAL-* advisories \
         (withdrawn skipped: {}, parse errors: {})",
        stats.entries_v1.len(),
        stats.entries_v2.len(),
        stats.advisory_count,
        stats.skipped_withdrawn,
        stats.skipped_parse_errors,
    );

    let built_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system time before epoch")?
        .as_secs();
    let outputs = [
        (
            FORMAT_VERSION_V1,
            TARGET_FPR_V1,
            &stats.entries_v1,
            "filter.bin",
            "manifest.json",
        ),
        (
            FORMAT_VERSION_V2,
            TARGET_FPR_V2,
            &stats.entries_v2,
            "filter-v2.bin",
            "manifest-v2.json",
        ),
    ];
    // Check every set before writing any file, so a bad dump never
    // leaves one format updated and the other stale.
    for (format_version, _, entries, _, _) in &outputs {
        if entries.len() < MIN_ENTRIES {
            bail!(
                "refusing to deploy: only {} v{format_version} entries (MIN_ENTRIES={}). \
                 Upstream OSV format may have changed or the dump is empty.",
                entries.len(),
                MIN_ENTRIES,
            );
        }
    }
    for (format_version, target_fpr, entries, filter_name, manifest_name) in outputs {
        let mut bloom = Bloom::try_new_with_format(
            format_version,
            entries.len() as u64,
            target_fpr,
            default_seed(),
        )?;
        bloom.set_built_at(built_at);
        for (name, key) in entries {
            bloom.insert(name, key);
        }
        let filter_bytes = bloom.encode();
        let manifest = Manifest {
            format_version,
            built_at_unix: built_at,
            built_at_rfc3339: format_rfc3339(built_at),
            entry_count: entries.len() as u32,
            advisory_count: stats.advisory_count,
            bloom_m_bits: bloom.m(),
            bloom_k_hashes: bloom.k(),
            bloom_byte_len: filter_bytes.len(),
            set_digest_sha256: sha256_hex_of_sorted(entries),
            filter_sha256: sha256_hex(&filter_bytes),
            target_fpr,
            source_url: args.osv_url.clone(),
            newest_mal_modified: stats.newest_mal_modified.clone(),
        };
        write_atomic(&args.out_dir.join(filter_name), &filter_bytes)?;
        let manifest_json = serde_json::to_vec_pretty(&manifest)?;
        write_atomic(&args.out_dir.join(manifest_name), &manifest_json)?;
        eprintln!(
            "wrote {} ({} bytes, {} entries) and {manifest_name}",
            args.out_dir.join(filter_name).display(),
            filter_bytes.len(),
            entries.len(),
        );
    }
    Ok(())
}

fn download(url: &str) -> Result<Vec<u8>> {
    let client = reqwest::blocking::Client::builder()
        .user_agent(concat!("osv-bloom-build/", env!("CARGO_PKG_VERSION")))
        .timeout(HTTP_TIMEOUT)
        .connect_timeout(std::time::Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::limited(3))
        .build()?;
    let mut resp = client.get(url).send()?.error_for_status()?;
    if let Some(len) = resp.content_length()
        && len > MAX_DOWNLOAD_BYTES
    {
        bail!(
            "OSV download advertised {len} bytes, exceeds MAX_DOWNLOAD_BYTES={MAX_DOWNLOAD_BYTES}"
        );
    }
    let cap = MAX_DOWNLOAD_BYTES.try_into().unwrap_or(usize::MAX);
    let mut buf =
        Vec::with_capacity(resp.content_length().unwrap_or(0).min(MAX_DOWNLOAD_BYTES) as usize);
    let mut reader = (&mut resp).take(MAX_DOWNLOAD_BYTES.saturating_add(1));
    std::io::copy(&mut reader, &mut buf).context("copy OSV body")?;
    if buf.len() > cap {
        bail!("OSV download exceeded MAX_DOWNLOAD_BYTES={MAX_DOWNLOAD_BYTES} mid-stream");
    }
    Ok(buf)
}

struct ExtractStats {
    /// Sorted, deduped `(name, key)` pairs for format v1.
    entries_v1: Vec<(String, String)>,
    /// Sorted, deduped `(name, key)` pairs for format v2.
    entries_v2: Vec<(String, String)>,
    advisory_count: u32,
    skipped_withdrawn: u32,
    skipped_parse_errors: u32,
    /// Max `modified` across consumed advisories. Strings compare
    /// lexicographically and RFC3339 with `Z` suffix sorts
    /// chronologically, so a plain `max()` over the strings works.
    newest_mal_modified: Option<String>,
}

/// Walks the zip, parses each `MAL-*.json` for the npm ecosystem,
/// and returns the sorted-deduped `(name, key)` sets plus skip
/// counters. Withdrawn advisories are excluded — they no longer
/// represent malicious uploads and would only produce gratuitous
/// live-API roundtrips for consumers.
fn extract_entries(zip_bytes: &[u8]) -> Result<ExtractStats> {
    let reader = std::io::Cursor::new(zip_bytes);
    let mut archive = zip::ZipArchive::new(reader).context("open zip")?;
    let mut set_v1: BTreeSet<(String, String)> = BTreeSet::new();
    let mut set_v2: BTreeSet<(String, String)> = BTreeSet::new();
    let mut advisory_count = 0u32;
    let mut skipped_withdrawn = 0u32;
    let mut skipped_parse_errors = 0u32;
    let mut newest_mal_modified: Option<String> = None;
    // Single reusable read buffer — beats allocating a fresh String
    // per entry and avoids serde_json's slow unbuffered `from_reader`
    // path. ~200k entries × ~1-10 KB each saved adds up.
    let mut body_buf: Vec<u8> = Vec::with_capacity(16 * 1024);

    for i in 0..archive.len() {
        let mut entry = archive.by_index(i).context("read zip entry")?;
        let name = entry.name().to_string();
        if !is_mal_json(&name) {
            continue;
        }
        if entry.size() > MAX_ENTRY_BYTES {
            eprintln!(
                "warn: skipping {name}: declared size {} exceeds MAX_ENTRY_BYTES={MAX_ENTRY_BYTES}",
                entry.size()
            );
            skipped_parse_errors += 1;
            continue;
        }
        body_buf.clear();
        let mut capped = (&mut entry).take(MAX_ENTRY_BYTES);
        if let Err(e) = std::io::copy(&mut capped, &mut body_buf) {
            eprintln!("warn: skipping {name}: read error: {e}");
            skipped_parse_errors += 1;
            continue;
        }
        let adv: Advisory = match serde_json::from_slice(&body_buf) {
            Ok(a) => a,
            Err(e) => {
                eprintln!("warn: skipping {name}: parse error: {e}");
                skipped_parse_errors += 1;
                continue;
            }
        };
        if !adv.id.starts_with("MAL-") {
            continue;
        }
        if adv.withdrawn.is_some() {
            skipped_withdrawn += 1;
            continue;
        }
        advisory_count += 1;
        if let Some(modified) = adv.modified.as_deref()
            && is_rfc3339_z(modified)
        {
            // Compare on the canonical 19-char prefix only.
            // OSV mixes `2024-01-01T00:00:00Z` and `2024-01-01T00:00:00.123Z`
            // in the same dump; raw lex-compare picks the wrong winner
            // when both fall in the same second because `'Z' (0x5A) >
            // '.' (0x2E)`. Truncating to second precision sidesteps
            // the issue at the cost of sub-second resolution that we
            // don't need for "newest advisory" reporting.
            let cmp_new = &modified[..19];
            let is_newer = match newest_mal_modified.as_deref() {
                Some(current) => &current[..19] < cmp_new,
                None => true,
            };
            if is_newer {
                newest_mal_modified = Some(modified.to_string());
            }
        }
        for affected in &adv.affected {
            if !affected.package.ecosystem.eq_ignore_ascii_case("npm") {
                continue;
            }
            let pkg = affected.package.name.trim();
            if pkg.is_empty() {
                continue;
            }
            for b in buckets_for(affected) {
                set_v1.insert((pkg.to_string(), b));
            }
            for key in keys_v2(affected) {
                set_v2.insert((pkg.to_string(), key));
            }
        }
    }
    Ok(ExtractStats {
        entries_v1: set_v1.into_iter().collect(),
        entries_v2: set_v2.into_iter().collect(),
        advisory_count,
        skipped_withdrawn,
        skipped_parse_errors,
        newest_mal_modified,
    })
}

/// Cheap structural check that the string looks like RFC3339 UTC with
/// a trailing `Z` and the canonical `YYYY-MM-DDTHH:MM:SS` prefix.
/// Doesn't validate calendar correctness — we just need
/// "compares chronologically by `<`" to hold for a max reduction.
/// Permits an optional fractional-seconds tail (OSV uses both).
fn is_rfc3339_z(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 20 || !s.ends_with('Z') {
        return false;
    }
    b[4] == b'-'
        && b[7] == b'-'
        && b[10] == b'T'
        && b[13] == b':'
        && b[16] == b':'
        && b[..4].iter().all(u8::is_ascii_digit)
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[8..10].iter().all(u8::is_ascii_digit)
        && b[11..13].iter().all(u8::is_ascii_digit)
        && b[14..16].iter().all(u8::is_ascii_digit)
        && b[17..19].iter().all(u8::is_ascii_digit)
}

fn is_mal_json(entry_name: &str) -> bool {
    let leaf = entry_name.rsplit('/').next().unwrap_or(entry_name);
    leaf.starts_with("MAL-") && leaf.ends_with(".json")
}

/// Format v1: enumerate semver buckets implied by an `affected` block. Prefers
/// the explicit `versions[]` (typical for MAL-*, which usually lists
/// the exact malicious upload). Falls back to range `events[]` —
/// `introduced: "0"` becomes a wildcard since we don't enumerate the
/// npm registry to expand it.
fn buckets_for(affected: &Affected) -> Vec<String> {
    let mut out: BTreeSet<String> = BTreeSet::new();
    for v in &affected.versions {
        if let Some(b) = bucket_of(v) {
            out.insert(b);
        }
    }
    if out.is_empty() {
        for range in &affected.ranges {
            for event in &range.events {
                if let Some(introduced) = event.introduced() {
                    if introduced == "0" {
                        out.insert(WILDCARD_BUCKET.to_string());
                    } else if let Some(b) = bucket_of(introduced) {
                        out.insert(b);
                    }
                }
                // Intentionally NOT emitting a bucket for `fixed`:
                // `fixed` is the FIRST UNAFFECTED version, so for a
                // cross-major range (introduced: "1.0.0",
                // fixed: "2.0.0") inserting bucket "2" would produce
                // a false-positive hit on a clean release. The
                // `introduced` event covers the affected major.
                if let Some(last) = event.last_affected()
                    && let Some(b) = bucket_of(last)
                {
                    out.insert(b);
                }
            }
        }
    }
    if out.is_empty() {
        // No version info at all — emit wildcard so any version of
        // this package trips the bloom and escalates to the live API.
        out.insert(WILDCARD_BUCKET.to_string());
    }
    out.into_iter().collect()
}

/// Format v2 keys for an `affected` block.
///
/// OSV counts a version as affected if `versions[]` lists it OR any
/// range covers it, so v2 keys both, where v1 reads ranges only when
/// `versions[]` is empty:
///
/// - each listed version that parses as strict semver gets its exact
///   key. Clean releases of the same package then miss the filter.
///   A listed version that only parses leniently gets its bucket, and
///   one that does not parse at all gets the wildcard, since the reader
///   cannot be relied on to canonicalise it the same way.
/// - each range adds the buckets it spans, or the wildcard when it is
///   unbounded or cannot be read. See [`range_keys_v2`].
/// - an entry with neither gets the wildcard.
fn keys_v2(affected: &Affected) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for v in &affected.versions {
        let key = exact_key_of(v)
            .or_else(|| bucket_of(v))
            .unwrap_or_else(|| WILDCARD_BUCKET.to_string());
        out.insert(key);
    }
    for range in &affected.ranges {
        range_keys_v2(range, &mut out);
    }
    if out.is_empty() {
        out.insert(WILDCARD_BUCKET.to_string());
    }
    out
}

/// Add the v2 keys for one range: for each affected interval, every
/// bucket from its `introduced` to its `fixed` / `last_affected`,
/// inclusive.
///
/// The `fixed` version's own bucket is included because its
/// prereleases sort below it (`2.0.0-rc.1 < 2.0.0`) and so fall inside
/// the range. `limit` events are ignored, which can only widen the
/// range. The wildcard stands in for the whole range when:
///
/// - the range is not `SEMVER` or `ECOSYSTEM` (e.g. `GIT` commits),
/// - an event's version does not parse, or `introduced` is `"0"`,
/// - the range is still open after its last event (affected up to the
///   newest release), or never opens,
/// - an interval crosses from 0.x into 1.x+, where the 0.x minors have
///   no upper bound to enumerate, or spans more than
///   [`MAX_RANGE_BUCKETS`] buckets.
fn range_keys_v2(range: &Range, out: &mut BTreeSet<String>) {
    let keys = range_intervals(range).and_then(|intervals| {
        let mut keys = Vec::new();
        for (lo, hi) in intervals {
            match (lo.major, hi.major) {
                (0, 0) if hi.minor - lo.minor < MAX_RANGE_BUCKETS => {
                    keys.extend((lo.minor..=hi.minor).map(|m| bucket(0, m)));
                }
                (1.., _) if hi.major - lo.major < MAX_RANGE_BUCKETS => {
                    keys.extend((lo.major..=hi.major).map(|m| bucket(m, 0)));
                }
                _ => return None,
            }
        }
        Some(keys)
    });
    match keys {
        Some(keys) => out.extend(keys),
        None => {
            out.insert(WILDCARD_BUCKET.to_string());
        }
    }
}

/// The closed `[introduced, fixed or last_affected]` intervals of a
/// range, found the way OSV evaluates one: sort the events by version
/// and walk them, opening on `introduced` and closing on `fixed` or
/// `last_affected`. A closing event at the same version as an
/// `introduced` sorts first, so that pair leaves the range open.
/// `None` when the range has to be keyed by the wildcard (see
/// [`range_keys_v2`]).
fn range_intervals(range: &Range) -> Option<Vec<(semver::Version, semver::Version)>> {
    if !matches!(range.kind.as_str(), "SEMVER" | "ECOSYSTEM") {
        return None;
    }
    // `false` sorts first: closing events before an `introduced` at
    // the same version.
    let mut events: Vec<(semver::Version, bool)> = Vec::new();
    for event in &range.events {
        if event.has_null_bound() {
            return None;
        }
        if let Some(introduced) = event.introduced() {
            if introduced.trim() == "0" {
                return None;
            }
            events.push((full_version(introduced)?, true));
        }
        let fixed = match &event.fixed {
            None => None,
            Some(serde_json::Value::String(fixed)) => Some(fixed.as_str()),
            Some(_) => return None,
        };
        for close in [fixed, event.last_affected()].into_iter().flatten() {
            events.push((full_version(close)?, false));
        }
    }
    events.sort();
    let mut intervals = Vec::new();
    let mut open: Option<semver::Version> = None;
    for (version, introduces) in events {
        if introduces {
            open.get_or_insert(version);
        } else if let Some(start) = open.take() {
            intervals.push((start, version));
        }
    }
    if open.is_some() || intervals.is_empty() {
        return None;
    }
    Some(intervals)
}

/// Parse a range event's version as semver after trimming, dropping a
/// leading `v`, and padding `1` / `1.2` to three components. Anything
/// else is `None`, so the range falls back to the wildcard.
///
/// Build metadata is dropped: it has no precedence, so keeping it
/// would let `1.0.0+z` sort after `1.0.0+a` and break the
/// closing-before-opening order at equal versions.
fn full_version(version_str: &str) -> Option<semver::Version> {
    let trimmed = version_str.trim();
    let stripped = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    let mut version = semver::Version::parse(stripped).ok().or_else(|| {
        let padded = match stripped.bytes().filter(|&b| b == b'.').count() {
            0 => format!("{stripped}.0.0"),
            1 => format!("{stripped}.0"),
            _ => return None,
        };
        semver::Version::parse(&padded).ok()
    })?;
    version.build = semver::BuildMetadata::EMPTY;
    Some(version)
}

/// The v2 exact key for a listed version, if it is strict semver after
/// trimming and dropping a leading `v`. Build metadata is dropped, as
/// npm drops it on publish, so `1.2.3+build` keys as `=1.2.3`.
fn exact_key_of(version_str: &str) -> Option<String> {
    let trimmed = version_str.trim();
    let stripped = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    let v = semver::Version::parse(stripped).ok()?;
    Some(exact_key(v.major, v.minor, v.patch, v.pre.as_str()))
}

/// Parse a version string leniently and return its bucket.
///
/// `semver::Version::parse` is strict-semver only: it rejects leading
/// `v`, two-component versions like `"1.0"`, four-component versions
/// like `"1.0.0.1"`, and other npm-flavoured deviations. Since OSV
/// advisories occasionally contain such strings, we try a few
/// normalisations before giving up: strip a leading `v`/`V`, pad to
/// three components, and finally fall back to parsing just the
/// leading `<major>[.<minor>]` numeric run.
fn bucket_of(version_str: &str) -> Option<String> {
    major_minor(version_str).map(|(major, minor)| bucket(major, minor))
}

/// The lenient `(major, minor)` parse behind [`bucket_of`].
fn major_minor(version_str: &str) -> Option<(u64, u64)> {
    let trimmed = version_str.trim();
    if trimmed.is_empty() {
        return None;
    }
    let stripped = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);

    if let Ok(v) = semver::Version::parse(stripped) {
        return Some((v.major, v.minor));
    }

    let dot_count = stripped.bytes().filter(|&b| b == b'.').count();
    if dot_count < 2 {
        let padded = match dot_count {
            0 => format!("{stripped}.0.0"),
            1 => format!("{stripped}.0"),
            _ => unreachable!(),
        };
        if let Ok(v) = semver::Version::parse(&padded) {
            return Some((v.major, v.minor));
        }
    }

    let head: String = stripped
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    if head.is_empty() {
        return None;
    }
    let mut parts = head.split('.');
    let major: u64 = parts.next()?.parse().ok()?;
    let minor: u64 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    Some((major, minor))
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex_encode(&h.finalize())
}

fn sha256_hex_of_sorted(entries: &[(String, String)]) -> String {
    let mut h = Sha256::new();
    for (name, bucket) in entries {
        h.update(name.as_bytes());
        h.update(b"\0");
        h.update(bucket.as_bytes());
        h.update(b"\n");
    }
    hex_encode(&h.finalize())
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn write_atomic(path: &std::path::Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().ok_or_else(|| err!("path has no parent"))?;
    let tmp = parent.join(format!(
        ".{}.tmp",
        path.file_name().and_then(|s| s.to_str()).unwrap_or("out")
    ));
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

/// Minimal RFC 3339 formatter (UTC), no external time crate needed.
fn format_rfc3339(unix_seconds: u64) -> String {
    let (y, mo, d, h, mi, s) = unix_to_ymdhms(unix_seconds);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z")
}

fn unix_to_ymdhms(mut secs: u64) -> (i64, u32, u32, u32, u32, u32) {
    let s = (secs % 60) as u32;
    secs /= 60;
    let mi = (secs % 60) as u32;
    secs /= 60;
    let h = (secs % 24) as u32;
    let mut days = (secs / 24) as i64;
    let mut year: i64 = 1970;
    loop {
        let dy = if is_leap(year) { 366 } else { 365 };
        if days < dy {
            break;
        }
        days -= dy;
        year += 1;
    }
    let dim = [
        31,
        if is_leap(year) { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    let mut month = 1u32;
    for &md in &dim {
        if days < md as i64 {
            break;
        }
        days -= md as i64;
        month += 1;
    }
    (year, month, days as u32 + 1, h, mi, s)
}

fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Test helper — build an `Affected` block with sensible defaults.
    /// Collapses six identical 5-line struct literals into one-liners.
    fn affected(name: &str, versions: &[&str], ranges: Vec<Range>) -> Affected {
        Affected {
            package: Package {
                name: name.into(),
                ecosystem: "npm".into(),
            },
            versions: versions.iter().map(|s| (*s).into()).collect(),
            ranges,
        }
    }

    fn range(events: &[(&str, &str)]) -> Range {
        Range {
            kind: "SEMVER".into(),
            events: events
                .iter()
                .map(|(kind, v)| {
                    let v = Some((*v).to_string());
                    match *kind {
                        "introduced" => Event {
                            introduced: v.map(Some),
                            ..Default::default()
                        },
                        "fixed" => Event {
                            fixed: v.map(serde_json::Value::String),
                            ..Default::default()
                        },
                        "last_affected" => Event {
                            last_affected: v.map(Some),
                            ..Default::default()
                        },
                        other => panic!("unknown event {other}"),
                    }
                })
                .collect(),
        }
    }

    fn v2(aff: &Affected) -> Vec<String> {
        keys_v2(aff).into_iter().collect()
    }

    #[test]
    fn keys_v2_keys_listed_versions_exactly() {
        // The debug@4.4.2 shape: one compromised release, no range.
        // v1 keyed this as bucket "4", flagging every debug 4.x.
        let aff = affected("debug", &["4.4.2"], vec![]);
        assert_eq!(v2(&aff), vec!["=4.4.2"]);
        let aff = affected(
            "chalk",
            &["5.6.1", "v0.3.0-beta.1", "1.0.0+build.7"],
            vec![],
        );
        assert_eq!(v2(&aff), vec!["=0.3.0-beta.1", "=1.0.0", "=5.6.1"]);
    }

    #[test]
    fn keys_v2_falls_back_for_non_strict_versions() {
        // Lenient-only parses keep the bucket; unparseable ones the
        // wildcard, since the reader's canonical form is unknown.
        let aff = affected("evil", &["1.2", "1.2.3.4"], vec![]);
        assert_eq!(v2(&aff), vec!["1"]);
        let aff = affected("evil", &["1.0.0", "latest"], vec![]);
        assert_eq!(v2(&aff), vec!["*", "=1.0.0"]);
    }

    #[test]
    fn keys_v2_unions_versions_with_introduced_zero() {
        // v1 ignores ranges whenever versions[] is set, so this only
        // flagged bucket "99" there.
        let aff = affected(
            "fake-linter-no-schema",
            &["99.2.2"],
            vec![range(&[("introduced", "0")])],
        );
        assert_eq!(v2(&aff), vec!["*", "=99.2.2"]);
    }

    #[test]
    fn keys_v2_bounded_range_spans_buckets_through_fixed() {
        let aff = affected(
            "@solana/web3.js",
            &[],
            vec![range(&[("introduced", "1.95.6"), ("fixed", "1.95.8")])],
        );
        assert_eq!(v2(&aff), vec!["1"]);
        // fixed 3.0.0 still covers 3.0.0-rc.1, so bucket "3" is kept.
        let aff = affected(
            "evil",
            &[],
            vec![range(&[("introduced", "1.0.0"), ("fixed", "3.0.0")])],
        );
        assert_eq!(v2(&aff), vec!["1", "2", "3"]);
        let aff = affected(
            "evil",
            &[],
            vec![range(&[
                ("introduced", "0.2.1"),
                ("last_affected", "0.4.0"),
            ])],
        );
        assert_eq!(v2(&aff), vec!["0.2", "0.3", "0.4"]);
    }

    #[test]
    fn keys_v2_open_or_unreadable_ranges_use_wildcard() {
        let open = range(&[("introduced", "1.2.2")]);
        let zero_to_one = range(&[("introduced", "0.3.0"), ("fixed", "1.2.0")]);
        let reopened = range(&[
            ("introduced", "1.0.0"),
            ("fixed", "1.1.0"),
            ("introduced", "2.0.0"),
        ]);
        // Two closes and a later reopen: equal counts, still open.
        let reopened_after_extra_fix = range(&[
            ("introduced", "1.0.0"),
            ("fixed", "1.5.0"),
            ("fixed", "1.6.0"),
            ("introduced", "2.0.0"),
        ]);
        let only_fixed = range(&[("fixed", "1.0.0")]);
        let same_version = range(&[("introduced", "1.0.0"), ("fixed", "1.0.0")]);
        // Build metadata has no precedence, so this is the same tie.
        let build_tie = range(&[
            ("introduced", "1.0.0"),
            ("fixed", "1.0.0+z"),
            ("introduced", "1.0.0+a"),
        ]);
        let wide = range(&[("introduced", "1.0.0"), ("fixed", "500.0.0")]);
        let bad = range(&[("introduced", "1.0.0"), ("fixed", "soon")]);
        let backwards = range(&[("introduced", "3.0.0"), ("fixed", "1.0.0")]);
        let mut git = range(&[("introduced", "1.0.0"), ("fixed", "1.1.0")]);
        git.kind = "GIT".into();
        for r in [
            open,
            zero_to_one,
            reopened,
            reopened_after_extra_fix,
            only_fixed,
            same_version,
            build_tie,
            wide,
            bad,
            backwards,
            git,
        ] {
            assert_eq!(v2(&affected("evil", &[], vec![r])), vec!["*"]);
        }
    }

    #[test]
    fn keys_v2_walks_events_in_version_order() {
        // Out of order in the file, two closed intervals once sorted.
        let aff = affected(
            "evil",
            &[],
            vec![range(&[
                ("fixed", "5.1.0"),
                ("introduced", "1.2.0"),
                ("introduced", "5.0.0"),
                ("fixed", "1.3.0"),
            ])],
        );
        assert_eq!(v2(&aff), vec!["1", "5"]);
    }

    #[test]
    fn odd_json_types_in_v2_only_fields_keep_the_advisory() {
        let parse = |ranges: &str| -> Affected {
            serde_json::from_str(&format!(
                r#"{{"package":{{"name":"evil","ecosystem":"npm"}},"versions":["1.0.0"],
                    "ranges":{ranges}}}"#
            ))
            .unwrap()
        };
        // A malformed `fixed` before a valid one must not let the valid
        // one close the range.
        let aff = parse(
            r#"[{"type":"SEMVER","events":[{"introduced":"2.0.0"},{"fixed":7},{"fixed":"2.5.0"}]}]"#,
        );
        assert_eq!(buckets_for(&aff), vec!["1"]);
        assert_eq!(v2(&aff), vec!["*", "=1.0.0"]);
        let aff = parse(
            r#"[{"type":"SEMVER","events":[{"introduced":"2.0.0"},{"fixed":null},{"fixed":"2.5.0"}]}]"#,
        );
        assert_eq!(buckets_for(&aff), vec!["1"]);
        assert_eq!(v2(&aff), vec!["*", "=1.0.0"]);
        for extra in [r#"{"introduced":null}"#, r#"{"last_affected":null}"#] {
            let aff = parse(&format!(
                r#"[{{"type":"SEMVER","events":[{{"introduced":"2.0.0"}},{{"fixed":"2.5.0"}},{extra}]}}]"#
            ));
            assert_eq!(buckets_for(&aff), vec!["1"], "{extra}");
            assert_eq!(v2(&aff), vec!["*", "=1.0.0"], "{extra}");
        }
        // Without the malformed event the same range is bounded.
        let aff =
            parse(r#"[{"type":"SEMVER","events":[{"introduced":"2.0.0"},{"fixed":"2.5.0"}]}]"#);
        assert_eq!(v2(&aff), vec!["2", "=1.0.0"]);
        let aff = parse(r#"[{"type":7,"events":[{"introduced":"2.0.0"},{"fixed":"2.5.0"}]}]"#);
        assert_eq!(buckets_for(&aff), vec!["1"]);
        assert_eq!(v2(&aff), vec!["*", "=1.0.0"]);
    }

    #[test]
    fn keys_v2_empty_affected_emits_wildcard() {
        assert_eq!(v2(&affected("evil", &[], vec![])), vec!["*"]);
    }

    /// Every version an advisory lists, and every version inside one of
    /// its bounded ranges, must hit a v2 filter built from its keys.
    #[test]
    fn keys_v2_filter_hits_every_affected_version() {
        let advisories = [
            affected("debug", &["4.4.2"], vec![]),
            affected("pre", &["0.18.4", "0.18.5-beta.2"], vec![]),
            affected(
                "ranged",
                &["9.9.9"],
                vec![range(&[("introduced", "1.4.0"), ("fixed", "3.0.0")])],
            ),
            affected("wild", &[], vec![range(&[("introduced", "0")])]),
        ];
        let mut bloom =
            Bloom::try_new_with_format(FORMAT_VERSION_V2, 1_000, TARGET_FPR_V2, default_seed())
                .unwrap();
        for aff in &advisories {
            for key in keys_v2(aff) {
                bloom.insert(&aff.package.name, &key);
            }
        }
        let hits = [
            ("debug", 4, 4, 2, ""),
            ("pre", 0, 18, 4, ""),
            ("pre", 0, 18, 5, "beta.2"),
            ("ranged", 9, 9, 9, ""),
            ("ranged", 1, 4, 0, ""),
            ("ranged", 2, 7, 1, ""),
            ("ranged", 3, 0, 0, "rc.1"),
            ("wild", 0, 0, 1, ""),
            ("wild", 42, 0, 0, ""),
        ];
        for (name, major, minor, patch, pre) in hits {
            assert!(
                bloom.contains_version(name, major, minor, patch, pre),
                "{name}@{major}.{minor}.{patch}-{pre} must hit"
            );
        }
        // Clean releases of the exact-only packages miss.
        assert!(!bloom.contains_version("debug", 4, 4, 1, ""));
        assert!(!bloom.contains_version("debug", 4, 4, 3, ""));
        assert!(!bloom.contains_version("pre", 0, 18, 5, ""));
    }

    #[test]
    fn is_mal_json_recognizes_root_and_nested() {
        assert!(is_mal_json("MAL-2024-1234.json"));
        assert!(is_mal_json("npm/MAL-2024-1234.json"));
        assert!(!is_mal_json("GHSA-aaaa-bbbb-cccc.json"));
        assert!(!is_mal_json("MAL-2024-1234.json.bak"));
    }

    #[test]
    fn bucket_of_one_x_yields_major_string() {
        assert_eq!(bucket_of("1.2.3").as_deref(), Some("1"));
        assert_eq!(bucket_of("0.3.7").as_deref(), Some("0.3"));
        assert_eq!(bucket_of("0.0.1").as_deref(), Some("0.0"));
        assert_eq!(bucket_of("not-a-version"), None);
    }

    #[test]
    fn buckets_for_uses_versions_when_present() {
        let aff = affected("evil", &["1.2.3", "2.0.0", "0.3.1"], vec![]);
        let mut got = buckets_for(&aff);
        got.sort();
        assert_eq!(got, vec!["0.3", "1", "2"]);
    }

    #[test]
    fn buckets_for_falls_back_to_range_events() {
        let aff = affected(
            "evil",
            &[],
            vec![Range {
                kind: "SEMVER".into(),
                events: vec![Event {
                    introduced: Some(Some("1.4.0".into())),
                    ..Default::default()
                }],
            }],
        );
        assert_eq!(buckets_for(&aff), vec!["1"]);
    }

    #[test]
    fn buckets_for_emits_wildcard_for_introduced_zero() {
        let aff = affected(
            "evil",
            &[],
            vec![Range {
                kind: "SEMVER".into(),
                events: vec![Event {
                    introduced: Some(Some("0".into())),
                    ..Default::default()
                }],
            }],
        );
        assert_eq!(buckets_for(&aff), vec!["*"]);
    }

    #[test]
    fn buckets_for_empty_affected_emits_wildcard() {
        let aff = affected("evil", &[], vec![]);
        assert_eq!(buckets_for(&aff), vec!["*"]);
    }

    #[test]
    fn format_rfc3339_known_timestamp() {
        // 2024-01-01T00:00:00Z
        assert_eq!(format_rfc3339(1_704_067_200), "2024-01-01T00:00:00Z");
        // 2024-02-29T12:34:56Z (leap day)
        assert_eq!(format_rfc3339(1_709_210_096), "2024-02-29T12:34:56Z");
    }

    #[test]
    fn format_rfc3339_epoch_and_non_leap_century() {
        assert_eq!(format_rfc3339(0), "1970-01-01T00:00:00Z");
        // 2100-03-01T00:00:00Z — 2100 is divisible by 100 but not 400,
        // so March 1 is *not* preceded by a Feb 29. Days since epoch
        // = 130*365 + 32 leap days + 31 (Jan) + 28 (Feb) = 47541.
        assert_eq!(format_rfc3339(4_107_542_400), "2100-03-01T00:00:00Z");
    }

    #[test]
    fn bucket_of_strips_v_prefix() {
        assert_eq!(bucket_of("v1.2.3").as_deref(), Some("1"));
        assert_eq!(bucket_of("V0.3.0").as_deref(), Some("0.3"));
    }

    #[test]
    fn bucket_of_pads_short_forms() {
        assert_eq!(bucket_of("1").as_deref(), Some("1"));
        assert_eq!(bucket_of("1.2").as_deref(), Some("1"));
        assert_eq!(bucket_of("0.3").as_deref(), Some("0.3"));
    }

    #[test]
    fn bucket_of_handles_four_component() {
        assert_eq!(bucket_of("1.2.3.4").as_deref(), Some("1"));
    }

    #[test]
    fn bucket_of_rejects_non_numeric() {
        assert_eq!(bucket_of("not-a-version"), None);
        assert_eq!(bucket_of(""), None);
        assert_eq!(bucket_of("   "), None);
    }

    #[test]
    fn bucket_of_accepts_prerelease() {
        // Strict semver accepts prerelease; major bucket unchanged.
        assert_eq!(bucket_of("1.0.0-beta.1").as_deref(), Some("1"));
        assert_eq!(bucket_of("v2.0.0-rc.1").as_deref(), Some("2"));
    }

    #[test]
    fn buckets_for_cross_major_range_no_longer_emits_fixed_major() {
        // introduced: 1.0.0, fixed: 2.0.0 → 1.x is affected, 2.0 is the
        // first clean release. `fixed` is not deserialised, so bucket
        // "2" must NOT appear.
        let aff = affected(
            "evil",
            &[],
            vec![Range {
                kind: "SEMVER".into(),
                events: vec![Event {
                    introduced: Some(Some("1.0.0".into())),
                    ..Default::default()
                }],
            }],
        );
        assert_eq!(buckets_for(&aff), vec!["1"]);
    }

    #[test]
    fn buckets_for_scoped_pre_one_pkg_uses_zero_minor() {
        // Regression for the TanStack 2026-05-11 incident pattern: a
        // scoped pre-1.0 package gets a `0.<minor>` bucket so the
        // reader can probe by (name, "0.x") without expanding into
        // every patch version.
        let aff = affected("@tanstack/start-client-core", &["0.18.4", "0.18.5"], vec![]);
        assert_eq!(buckets_for(&aff), vec!["0.18"]);
    }

    #[test]
    fn rfc3339_prefix_compare_handles_mixed_fractional() {
        // Regression: canonical `Z` (0x5A) lex-compares > `.` (0x2E),
        // so a naive max() over raw strings picks `"...00Z"` over a
        // chronologically later `"...00.999Z"` in the same second.
        // The build code takes `&s[..19]` to dodge this.
        let canonical = "2024-01-01T00:00:00Z";
        let fractional = "2024-01-01T00:00:00.999999Z";
        assert!(canonical > fractional, "raw lex compare is footgunny");
        assert_eq!(&canonical[..19], &fractional[..19]);
    }

    #[test]
    fn rfc3339_z_check_accepts_canonical_and_fractional() {
        assert!(is_rfc3339_z("2024-01-15T12:30:45Z"));
        assert!(is_rfc3339_z("2024-01-15T12:30:45.123Z"));
        assert!(is_rfc3339_z("2024-01-15T12:30:45.123456789Z"));
        assert!(!is_rfc3339_z("2024-01-15T12:30:45"));
        assert!(!is_rfc3339_z("not-a-date"));
        assert!(!is_rfc3339_z(""));
        assert!(!is_rfc3339_z("2024/01/15T12:30:45Z"));
    }

    #[test]
    fn buckets_for_last_affected_still_emits() {
        let aff = affected(
            "evil",
            &[],
            vec![Range {
                kind: "SEMVER".into(),
                events: vec![
                    Event {
                        introduced: Some(Some("1.0.0".into())),
                        ..Default::default()
                    },
                    Event {
                        last_affected: Some(Some("3.2.1".into())),
                        ..Default::default()
                    },
                ],
            }],
        );
        let mut got = buckets_for(&aff);
        got.sort();
        assert_eq!(got, vec!["1", "3"]);
    }
}
