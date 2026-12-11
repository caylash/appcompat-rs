# appcompat

[![crates.io](https://img.shields.io/crates/v/appcompat.svg)](https://crates.io/crates/appcompat)
[![docs.rs](https://docs.rs/appcompat/badge.svg)](https://docs.rs/appcompat)
[![license](https://img.shields.io/crates/l/appcompat.svg)](#license)

## Features

- ShimCache (AppCompatCache) entries from a SYSTEM hive or a raw `AppCompatCache` value
- Amcache.hve file records (path, SHA-1, size, version info) and installed programs
- Correlation by normalized path: both artifacts, ShimCache only, Amcache only
- Built-in read-only registry hive reader with `.LOG1`/`.LOG2` transaction-log replay
- Pure Rust, no `unsafe`, cross-platform (Linux, macOS, Windows)
- Errors instead of panics or endless loops on malformed input

## Installation

```sh
cargo add appcompat
```

## Usage

```rust,no_run
use appcompat::{amcache, correlate, hive::Hive, shimcache};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let system = Hive::open("SYSTEM")?;
    let amcache_hive = Hive::open("Amcache.hve")?;

    let shim = shimcache::from_system_hive(&system)?;
    let inventory = amcache::parse(&amcache_hive)?;

    let result = correlate::correlate(&shim, &inventory.files);
    for program in &result.programs {
        println!("{:?}  {}", program.presence(), program.path);
    }
    Ok(())
}
```

| Call | Returns |
| --- | --- |
| `Hive::open(path)` | Hive from disk, `.LOG1`/`.LOG2` next to it replayed |
| `Hive::new(bytes, &logs)` | Hive from bytes in memory, `logs` replayed |
| `shimcache::from_system_hive(&hive)` | ShimCache entries from a SYSTEM hive |
| `shimcache::parse(bytes)` | ShimCache entries from a raw `AppCompatCache` value |
| `amcache::parse(&hive)` | Amcache file records and installed programs |
| `correlate::correlate(&shim, &files)` | Rows per program path, plus unjoinable entries |

## Supported formats

| Input | Supported | Not supported |
| --- | --- | --- |
| ShimCache | Windows 10, 11 | XP to 8.1 (`Error::UnsupportedFormat`) |
| Amcache | `Root\InventoryApplicationFile` (Windows 10 1709+, 11) | `Root\File` (`Error::UnsupportedFormat`) |
| Transaction logs | Windows 8.1+ `HvLE` | Pre-8.1 `DIRT` (`Error::Replay`) |
| Hive contents | Keys, values, all subkey list kinds, big data | Deleted keys and values, security descriptors, class names |

## License

[MIT](https://opensource.org/licenses/MIT) or [Apache-2.0](https://www.apache.org/licenses/LICENSE-2.0), at your option (texts in `LICENSE`)
