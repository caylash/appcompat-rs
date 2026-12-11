# appcompat

Parse the two Windows "application compatibility" artifacts, **ShimCache**
(AppCompatCache) and **Amcache.hve**, from offline files, and **correlate**
them by program path.

It is a library for building your own tools on top of: a command-line
triage tool, a JSON or CSV exporter, or an importer for your timeline
platform.

* Pure Rust, no `unsafe`, no Windows API: it builds and runs on Linux, macOS
  and Windows, so you can examine evidence from any analysis machine.
* Includes its own read-only registry hive reader **with transaction-log
  replay**, so a dirty `Amcache.hve` copied from a live system still yields
  its newest records.
* Malformed input returns an error; it never panics or loops (see
  [Robustness](#robustness)).

```rust,no_run
use appcompat::{amcache, correlate, hive::Hive, shimcache};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Offline copies of C:\Windows\System32\config\SYSTEM and
    // C:\Windows\AppCompat\Programs\Amcache.hve. Any .LOG1/.LOG2 files next
    // to them are replayed automatically.
    let system = Hive::open("SYSTEM")?;
    let amcache_hive = Hive::open("Amcache.hve")?;

    let shim = shimcache::from_system_hive(&system)?;
    let inventory = amcache::parse(&amcache_hive)?;

    let result = correlate::correlate(&shim, &inventory.files);
    for program in result.with_presence(correlate::Presence::ShimCacheOnly) {
        println!("cached but never inventoried: {}", program.path);
    }
    for entry in &result.unmatched_shimcache {
        println!("not joinable (device/UNC path): {}", entry.path);
    }
    Ok(())
}
```

Add it with `cargo add appcompat`. The full API reference is on
[docs.rs](https://docs.rs/appcompat).

| Call | Returns |
| --- | --- |
| `Hive::open(path)` | A hive read from disk, with `.LOG1`/`.LOG2` next to it replayed |
| `Hive::new(bytes, &logs)` | The same from bytes you already have |
| `shimcache::from_system_hive(&hive)` | ShimCache entries from a SYSTEM hive |
| `shimcache::parse(bytes)` | ShimCache entries from a raw `AppCompatCache` value read with another tool |
| `amcache::parse(&hive)` | Amcache file records and installed programs |
| `correlate::correlate(&shim, &files)` | One row per program path, with its `Presence`, plus what could not be joined |

Results are plain structs with public fields, ready to serialize however
your tool needs.

## Why both, and why correlate

Each artifact is written by a different part of Windows for a different
reason, and **neither proves on its own that a program ran** on Windows 10/11.
Seeing a path in both is stronger than either alone, and disagreement is a
lead worth explaining. The `correlate` module joins them by a normalized path
and sorts every program into one of three groups:

| Presence | What it can mean (leads, not conclusions) |
|---|---|
| `Both` | Windows both compatibility-checked and inventoried the file. Amcache adds the SHA-1, size, publisher and version to the ShimCache entry. |
| `ShimCacheOnly` | The file was cached but not inventoried: the Appraiser task may not have run since, the file may have been deleted before it did, or the Amcache record was removed. |
| `AmcacheOnly` | Inventoried but not cached: the ShimCache may have rotated the entry out (it keeps a limited number), or the system has not shut down cleanly since (ShimCache is written to the registry only at shutdown). |

Entries whose path cannot be normalized (device paths like
`\Device\HarddiskVolume3\...`, UNC shares, volume GUIDs) are listed in
`unmatched_shimcache` / `unmatched_amcache` instead of being dropped, so you
can see exactly what the join could not cover. Mapping a device path to a
drive letter needs information from the original machine (mounted devices),
which neither artifact contains.

## ShimCache (AppCompatCache)

**What it is.** The Application Compatibility cache remembers which
executables Windows has checked for compatibility fixes ("shims"), so it does
not re-check them. Windows keeps it in memory and saves it to
`HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache`, value
`AppCompatCache`, **when the system shuts down or restarts**.

**What each entry records:** the path (as the kernel saw it, often
`\??\C:\...`), the file's **last-modified time** from the file system, and an
opaque data blob. Entries are stored most recent first, so the position
(`ShimCacheEntry::position`) is a relative order, not a time.
Packaged (Store/MSIX) apps are recorded as a tab-separated package identity
instead of a path, with no timestamp; they have no file path to join on, so
they land in `unmatched_shimcache`.

**What it does not prove:**

* **Presence is not execution** on Windows 10/11. Files are added when Windows
  evaluates them, which also happens when a folder is browsed or a file is
  inspected without being run. (Windows XP had an execution flag; research
  suggests the data blob on Windows 10/11 may encode one, but that is not
  established, so this crate keeps the blob raw and does not interpret it.)
* **The timestamp is not when the program ran or was cached.** It is the
  file's last-modified time at the moment it was cached. Comparing it to the
  file system's current timestamps can reveal a file that was replaced or
  timestomped later.
* **Entries since the last clean shutdown are missing** from the registry
  copy, because the in-memory cache had not been written yet.

**Supported layouts:** Windows 10 and 11 (header length 0x30 or 0x34,
`10ts` entries). Windows XP, Server 2003/Vista/2008, 7/2008 R2, 8.0 and 8.1 are
recognized and rejected with `Error::UnsupportedFormat` naming the version,
so "unsupported" is never confused with "corrupt".

## Amcache.hve

**What it is.** `C:\Windows\AppCompat\Programs\Amcache.hve` is a registry
hive (its own file, not part of the live registry) filled by the
Compatibility Appraiser, a scheduled telemetry task that inventories
executables and installed programs. This crate reads the Windows 10 1709+ /
Windows 11 layout:

* `Root\InventoryApplicationFile\<record>` → `amcache::AmcacheFile`: the full
  path (`LowerCaseLongPath`), SHA-1 (`FileId`), size, PE version-resource
  fields (name, publisher, version, product), the PE compile time
  (`LinkDate`), binary type, and the `ProgramId` of its installed program.
* `Root\InventoryApplication\<ProgramId>` → `amcache::AmcacheApplication`:
  name, publisher, version, install date and folder, uninstall string.
  `Amcache::application_for` links a file to its program.

**What it does not prove:**

* **Presence is not execution.** The Appraiser inventories files it finds,
  including files that were installed or copied but never run.
* **The key timestamp is when the inventory record was written**, not when
  the file first appeared or ran.
* **The SHA-1 covers only the first 31,457,280 bytes** (30 MiB) of the file,
  so for larger files it is not the whole-file SHA-1 a hashing tool reports.
  For smaller files it is, and a match against a known-bad hash is strong
  evidence the file existed on the system.
* **Version-resource fields and `LinkDate` are set by the file's author**, so
  they are easy to forge. `Publisher` is not a verified code-signing identity.

Older Amcache layouts (Windows 8 and early Windows 10, with `Root\File`
instead) are rejected with `Error::UnsupportedFormat`.

### Dirty hives and transaction logs

Since Windows 8.1, Windows writes registry changes to the hive's
`.LOG1`/`.LOG2` files first and to the hive file itself later. A hive copied
before Windows caught up is "dirty", and its **newest changes exist only in
the logs**. `Hive::open` and `Hive::new` replay the logs into an in-memory
copy (the files are never modified) and refuse a dirty hive without logs
(`Error::DirtyHive`). `Hive::new_ignoring_logs` reads the hive file as it is,
which is useful when the logs were not collected, but the newest records may
be missing.

Always collect `Amcache.hve`, `Amcache.hve.LOG1` and `Amcache.hve.LOG2`
together (likewise for `SYSTEM`).

## The hive reader

`appcompat::hive` is a general read-only parser for the registry "regf"
format, kept independent of the artifact code so it can become its own crate.

Supported: base block validation (signature, version 1.3 to 1.6, checksum),
hive bins and cells, keys (`nk`), values (`vk`, inline and cell data), all
subkey list kinds (`li`, `lf`, `lh`, `ri`), big data (`db`, values over
16,344 bytes, which real ShimCache values usually are), Latin-1 and UTF-16
names, and Windows 8.1+ (`HvLE`) transaction-log replay with Marvin32 hash
checks.

Not supported: recovery of deleted keys and values (free cells are never
read), pre-Windows 8.1 logs (`DIRT` format), security descriptors and class
names.

## Robustness

Evidence files can be damaged or deliberately malformed, so the reader:

* indexes every cell when the hive opens, and requires every stored offset to
  land exactly on the start of an allocated cell, so a bad offset cannot make
  it read from the middle of another record;
* requires each key to name its real parent and to be listed only once, which
  makes loops in the key tree impossible: walking from the root visits each
  key at most once;
* never trusts a stored size for an allocation before the data it describes
  has been checked;
* is tested with thousands of seeded random corruptions of synthetic hives
  and logs (`cargo test`).

## Testing

```sh
cargo test
cargo clippy --all-targets -- -D warnings
```

All fixtures are **synthetic**: the tests build hives, ShimCache values and
transaction logs in memory from made-up names (`src/tests.rs`). No real
hive is committed, because real ones contain the owner's file paths, user
names and history. If you test against your own machine's files, keep them
out of the repository.

Beyond the synthetic tests, the ShimCache parser was checked against a real
Windows 11 (build 26200) cache: all 1,024 entries parse with strict framing.

## Provenance

The ShimCache parser, path normalization, hive cell index and log replay are
ported from the author's earlier (unpublished) Windows scanner and its tests.
The Amcache decoding, hive tree traversal and correlation were written for
this crate from the public documentation below.

## References

* Maxim Suhanov, *Windows registry file format specification*,
  <https://github.com/msuhanov/regf> (hive and transaction-log layout,
  Marvin32 seed).
* libyal dtformats, *Application Compatibility Cache key* (ShimCache layouts
  per Windows version).
* Andrew Davis (Mandiant), *Leveraging the Application Compatibility Cache in
  Forensic Investigations* (2012).
* Blanche Lagny (ANSSI), *Analysis of the AmCache* (2019) (inventory keys,
  `FileId` hashing).

## License

Licensed under either of

* Apache License, Version 2.0
* MIT license

at your option. Both texts are in the `LICENSE` file.

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in this crate by you, as defined in the Apache-2.0
license, shall be dual licensed as above, without any additional terms or
conditions.
