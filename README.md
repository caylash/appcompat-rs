# appcompat

[![crates.io](https://img.shields.io/crates/v/appcompat.svg)](https://crates.io/crates/appcompat)
[![docs.rs](https://docs.rs/appcompat/badge.svg)](https://docs.rs/appcompat)
[![license](https://img.shields.io/crates/l/appcompat.svg)](#license)

Parse the Windows ShimCache (AppCompatCache) and Amcache.hve from offline files, and correlate them by program path.

## Features

- ShimCache entries from a SYSTEM hive or a raw `AppCompatCache` value
- Amcache file records (path, SHA-1, size, version info) and installed programs
- Correlation by normalized path: in both artifacts, ShimCache only, or Amcache only
- Built-in read-only registry hive reader with `.LOG1`/`.LOG2` transaction-log replay
- Pure Rust, no `unsafe`; runs on Linux, macOS and Windows
- Malformed input returns an error, never a panic or an endless loop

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

`Hive::open` replays any `.LOG1`/`.LOG2` files next to the hive. Collect them together with the hive: a hive copied from a running system often holds its newest records only in the logs.

| Call | Returns |
| --- | --- |
| `Hive::open(path)` | A hive read from disk, with its logs replayed |
| `Hive::new(bytes, &logs)` | The same from bytes you already have |
| `shimcache::from_system_hive(&hive)` | ShimCache entries from a SYSTEM hive |
| `shimcache::parse(bytes)` | ShimCache entries from a raw `AppCompatCache` value |
| `amcache::parse(&hive)` | Amcache file records and installed programs |
| `correlate::correlate(&shim, &files)` | One row per program path, plus entries that could not be joined |

## Supported formats

| Input | Supported | Not supported |
| --- | --- | --- |
| ShimCache | Windows 10, 11 | XP to 8.1 (`Error::UnsupportedFormat`) |
| Amcache | `Root\InventoryApplicationFile` layout (Windows 10 1709+, 11) | Older `Root\File` layout (`Error::UnsupportedFormat`) |
| Transaction logs | Windows 8.1+ (`HvLE`) | Pre-8.1 `DIRT` logs (`Error::Replay`) |

Not supported: recovering deleted keys and values, security descriptors, class names.

## License

Licensed under either of the [Apache License, Version 2.0](https://www.apache.org/licenses/LICENSE-2.0) or the [MIT license](https://opensource.org/licenses/MIT), at your option. Both texts are in the `LICENSE` file.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this crate by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
