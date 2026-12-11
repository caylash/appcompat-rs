# appcompat

[![crates.io](https://img.shields.io/crates/v/appcompat.svg)](https://crates.io/crates/appcompat)
[![docs.rs](https://docs.rs/appcompat/badge.svg)](https://docs.rs/appcompat)
[![license](https://img.shields.io/crates/l/appcompat.svg)](#license)

## Features

- ShimCache · Windows 10/11 · SYSTEM, raw `AppCompatCache`, Store/MSIX
- Amcache · Windows 10 1709+/11 · SHA-1, size, version, installed apps
- Correlation by normalized path
- Optional `serde` · JSON, flat CSV records

## Installation

| Features | Command |
| --- | --- |
| Default | `cargo add appcompat` |
| `serde` | `cargo add appcompat --features serde` |

## Usage

```rust,no_run
use appcompat::{amcache, correlate::correlate, hive::Hive, shimcache};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let shim = shimcache::from_system_hive(&Hive::open("SYSTEM")?)?;
    let inventory = amcache::parse(&Hive::open("Amcache.hve")?)?;

    let result = correlate(&shim, &inventory.files);
    for program in &result.programs {
        println!("{:?}  {}", program.presence(), program.path);
    }
    Ok(())
}
```

### CSV (`serde` + `csv`)

```rs
let mut writer = csv::Writer::from_writer(std::io::stdout());
for row in result.csv_rows() {
    writer.serialize(row)?;
}
writer.flush()?;
```

## API

| Call | Result |
| --- | --- |
| `Hive::open(path)` | Hive + adjacent `.LOG1`/`.LOG2` replay |
| `Hive::new(bytes, &logs)` | In-memory hive + log replay |
| `shimcache::from_system_hive(&system)` | ShimCache entries from SYSTEM |
| `shimcache::parse(bytes)` | Entries from raw `AppCompatCache` |
| `entry.packaged_app()` | `Option<PackagedApp>` |
| `amcache::parse(&hive)` | Files + applications |
| `inventory.application_for(file)` | `Option<&AmcacheApplication>` |
| `correlate(&shim, &inventory.files)` | Programs + unmatched records |
| `program.presence()` | `Both`, `ShimCacheOnly`, `AmcacheOnly` |
| `result.csv_rows()` | `path`, `presence`, `sha1`, `size` |

## License

- [MIT](https://opensource.org/licenses/MIT) OR [Apache-2.0](https://www.apache.org/licenses/LICENSE-2.0)
