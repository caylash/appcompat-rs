#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// Read-only parser for Windows registry hive files, with transaction-log replay.
pub mod hive;
#[cfg(test)]
mod tests;

use chrono::{DateTime, Utc};
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
/// Why parsing failed.
pub enum Error {
    /// A recognized layout this crate does not decode; names the Windows version.
    UnsupportedFormat(&'static str),
    /// The bytes do not match the expected layout.
    Malformed {
        /// Byte position in the input where parsing stopped.
        offset: usize,
        /// What did not match.
        reason: &'static str,
    },
    /// The hive has changes that exist only in its transaction logs, and none were given.
    DirtyHive,
    /// The transaction logs could not be replayed into the hive.
    Replay(&'static str),
    /// A key or value the artifact needs is not in the hive.
    Missing(&'static str),
    /// A hive or log file could not be read.
    Io(std::io::ErrorKind),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::UnsupportedFormat(version) => write!(f, "unsupported format: {version}"),
            Error::Malformed { offset, reason } => {
                write!(f, "malformed data at byte {offset}: {reason}")
            }
            Error::DirtyHive => write!(
                f,
                "hive has pending changes in its transaction logs; supply the .LOG1/.LOG2 files"
            ),
            Error::Replay(reason) => write!(f, "transaction log replay failed: {reason}"),
            Error::Missing(what) => write!(f, "not found in hive: {what}"),
            Error::Io(kind) => write!(f, "could not read file: {kind}"),
        }
    }
}

impl std::error::Error for Error {}

pub(crate) const FILETIME_UNIX_EPOCH: u64 = 116_444_736_000_000_000;
const FILETIME_TICKS_PER_SECOND: i64 = 10_000_000;
const NANOS_PER_FILETIME_TICK: u32 = 100;

/// `None` for 0 (nothing recorded) and above `i64::MAX`, which Windows also rejects.
pub fn filetime_to_utc(ticks: u64) -> Option<DateTime<Utc>> {
    if ticks == 0 || ticks > i64::MAX as u64 {
        return None;
    }
    let since_unix = ticks as i64 - FILETIME_UNIX_EPOCH as i64;
    let seconds = since_unix.div_euclid(FILETIME_TICKS_PER_SECOND);
    let nanos = since_unix.rem_euclid(FILETIME_TICKS_PER_SECOND) as u32 * NANOS_PER_FILETIME_TICK;
    DateTime::from_timestamp(seconds, nanos)
}

pub(crate) fn malformed(offset: usize, reason: &'static str) -> Error {
    Error::Malformed { offset, reason }
}

pub(crate) fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}

pub(crate) fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

pub(crate) fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(at..at.checked_add(8)?)?.try_into().ok()?,
    ))
}

pub(crate) fn utf16_units(bytes: &[u8]) -> impl Iterator<Item = u16> + '_ {
    bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
}

pub(crate) fn write_u32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

/// Path normalization used to join the two artifacts.
pub mod path {
    /// A lowercase `x:\...` join key for a local drive path; `None` for device, UNC, volume-GUID, stream and other ambiguous paths.
    pub fn normalize(path: &str) -> Option<String> {
        // NT object-manager (`\??\`) or Win32 long-path (`\\?\`) prefix; Windows never stacks them.
        let path = path
            .strip_prefix(r"\??\")
            .or_else(|| path.strip_prefix(r"\\?\"))
            .unwrap_or(path)
            .replace('/', "\\");
        let bytes = path.as_bytes();
        if bytes.len() < 3
            || !bytes[0].is_ascii_alphabetic()
            || &bytes[1..3] != b":\\"
            || path[2..].contains([':', '"', '*', '?', '<', '>', '|'])
            || path.chars().any(char::is_control)
        {
            return None;
        }
        if path
            .split('\\')
            .skip(1)
            .any(|part| part == "." || part == ".." || part.ends_with([' ', '.']))
        {
            return None;
        }
        // Unicode lowercasing approximates NTFS case matching.
        Some(path.to_lowercase())
    }

    #[cfg(test)]
    mod tests {
        use super::normalize;

        #[test]
        fn dos_spellings_normalize_and_other_namespaces_stay_unresolved() {
            for path in [
                r"C:\Tools\agent.exe",
                r"\??\C:\Tools\agent.exe",
                r"\\?\C:\Tools\agent.exe",
                "C:/Tools/agent.exe",
                r"c:\tools\AGENT.EXE",
            ] {
                assert_eq!(
                    normalize(path).as_deref(),
                    Some(r"c:\tools\agent.exe"),
                    "{path}"
                );
            }
            for path in [
                r"\Device\HarddiskVolume1\agent.exe",
                r"\??\UNC\host\share\agent.exe",
                r"\\?\UNC\host\share\agent.exe",
                r"\\host\share\agent.exe",
                r"\??\Volume{01234567-89ab-cdef-0123-456789abcdef}\agent.exe",
                r"\SystemRoot\System32\agent.exe",
                r"\??\C:\agent.exe:stream",
                r"\??\C:\safe\..\agent.exe",
                r"C:\safe\.\agent.exe",
                r"C:\trailing.\agent.exe",
                r"C:\trailing \agent.exe",
                r"\??\\??\C:\agent.exe",
                r"relative\agent.exe",
                r"C:relative.exe",
                "C:\\Tools\\line\nbreak.exe",
                "C:\\Tools\\control\u{1}char.exe",
                "",
            ] {
                assert_eq!(normalize(path), None, "{path:?}");
            }
        }
    }
}

/// ShimCache (AppCompatCache) parsing for Windows 10 and 11.
pub mod shimcache {
    use crate::hive::Hive;
    use crate::{Error, filetime_to_utc, malformed, u16_at, u32_at, u64_at, utf16_units};
    use chrono::{DateTime, Utc};

    const ENTRY_SIGNATURE: &[u8; 4] = b"10ts";
    const ENTRY_SIZE_AT: usize = 8;
    const ENTRY_HEADER_LEN: usize = 12;

    #[derive(Debug, Clone, PartialEq, Eq)]
    #[cfg_attr(feature = "serde", derive(serde::Serialize))]
    /// One cached program path or packaged app.
    pub struct ShimCacheEntry {
        /// 0 is the most recently inserted or updated entry.
        pub position: usize,
        /// The path or tab-separated [packaged app](Self::packaged_app) as recorded.
        pub path: String,
        /// The file's last-modified time, not when it ran or was cached.
        pub last_modified_filetime: u64,
        /// Undocumented per-entry data, kept raw.
        pub data: Vec<u8>,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    #[cfg_attr(feature = "serde", derive(serde::Serialize))]
    /// The seven fields of a Store/MSIX entry in ShimCache.
    pub struct PackagedApp<'a> {
        /// The leading hexadecimal value, whose meaning is unknown.
        pub unknown: u32,
        /// Package version in major.minor.build.revision order.
        pub version: String,
        /// Maximum tested OS version for the target device family.
        pub max_version_tested: String,
        /// Target machine code, such as `0x8664` for x64.
        pub architecture: u16,
        /// Package identity name.
        pub name: &'a str,
        /// Package publisher ID.
        pub publisher_id: &'a str,
        /// Resource ID as recorded, often empty or `neutral`.
        pub resource_id: &'a str,
    }

    impl ShimCacheEntry {
        /// [`Self::last_modified_filetime`] in UTC.
        pub fn last_modified(&self) -> Option<DateTime<Utc>> {
            filetime_to_utc(self.last_modified_filetime)
        }

        /// The path as a join key; see [`crate::path::normalize`].
        pub fn normalized_path(&self) -> Option<String> {
            crate::path::normalize(&self.path)
        }

        /// Decodes a Store/MSIX record, returning `None` for file paths or malformed records.
        pub fn packaged_app(&self) -> Option<PackagedApp<'_>> {
            let mut fields = self.path.split('\t');
            let unknown = hex_field(fields.next()?, 8)? as u32;
            let version = hex_field(fields.next()?, 16)?;
            let max_version_tested = hex_field(fields.next()?, 16)?;
            let architecture = hex_field(fields.next()?, 4)? as u16;
            let name = fields.next()?;
            let publisher_id = fields.next()?;
            let resource_id = fields.next()?;
            if name.is_empty() || publisher_id.is_empty() || fields.next().is_some() {
                return None;
            }
            Some(PackagedApp {
                unknown,
                version: package_version(version),
                max_version_tested: package_version(max_version_tested),
                architecture,
                name,
                publisher_id,
                resource_id,
            })
        }
    }

    fn hex_field(field: &str, width: usize) -> Option<u64> {
        if field.len() != width || !field.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        u64::from_str_radix(field, 16).ok()
    }

    fn package_version(packed: u64) -> String {
        let major = packed >> 48;
        let minor = (packed >> 32) as u16;
        let build = (packed >> 16) as u16;
        let revision = packed as u16;
        format!("{major}.{minor}.{build}.{revision}")
    }

    /// Parses the raw bytes of the `AppCompatCache` registry value.
    pub fn parse(value: &[u8]) -> Result<Vec<ShimCacheEntry>, Error> {
        let mut offset = header_len(value)?;
        let mut entries = Vec::new();
        while offset < value.len() {
            let entry = &value[offset..];
            if entry.get(..4) != Some(ENTRY_SIGNATURE) {
                return Err(malformed(offset, "expected `10ts` entry signature"));
            }
            let size = u32_at(entry, ENTRY_SIZE_AT)
                .ok_or_else(|| malformed(offset, "truncated entry header"))?;
            let end = ENTRY_HEADER_LEN
                .checked_add(size as usize)
                .filter(|end| *end <= entry.len())
                .ok_or_else(|| {
                    malformed(
                        offset + ENTRY_SIZE_AT,
                        "entry size runs past the end of the value",
                    )
                })?;
            let body = &entry[ENTRY_HEADER_LEN..end];
            entries.push(parse_body(body, offset + ENTRY_HEADER_LEN, entries.len())?);
            offset += end;
        }
        Ok(entries)
    }

    /// Reads and parses the cache from an offline SYSTEM hive.
    pub fn from_system_hive(hive: &Hive) -> Result<Vec<ShimCacheEntry>, Error> {
        // CurrentControlSet exists only on a live system; offline, Select\Current names it.
        let current = hive
            .open_key("Select")?
            .ok_or(Error::Missing("Select key (is this a SYSTEM hive?)"))?
            .value("Current")?
            .and_then(|value| value.dword())
            .ok_or(Error::Missing(r"Select\Current DWORD"))?;
        let path = format!(r"ControlSet{current:03}\Control\Session Manager\AppCompatCache");
        let value = hive
            .open_key(&path)?
            .ok_or(Error::Missing(
                r"ControlSet00N\Control\Session Manager\AppCompatCache key",
            ))?
            .value("AppCompatCache")?
            .ok_or(Error::Missing("AppCompatCache value"))?;
        parse(&value.data)
    }

    fn parse_body(
        body: &[u8],
        body_offset: usize,
        position: usize,
    ) -> Result<ShimCacheEntry, Error> {
        let path_len = u16_at(body, 0)
            .ok_or_else(|| malformed(body_offset, "entry too short for path length"))?
            as usize;
        if path_len == 0 || path_len % 2 != 0 {
            return Err(malformed(
                body_offset,
                "path length must be a non-zero even number of bytes",
            ));
        }
        let path_end = 2 + path_len;
        let path = body
            .get(2..path_end)
            .ok_or_else(|| malformed(body_offset, "path runs past the end of the entry"))?;
        let last_modified_filetime = u64_at(body, path_end)
            .ok_or_else(|| malformed(body_offset + path_end, "entry too short for timestamp"))?;
        let data_len_at = path_end + 8;
        let data_len = u32_at(body, data_len_at).ok_or_else(|| {
            malformed(body_offset + data_len_at, "entry too short for data length")
        })?;
        let data_start = data_len_at + 4;
        if data_start.checked_add(data_len as usize) != Some(body.len()) {
            return Err(malformed(
                body_offset + data_len_at,
                "data length does not match entry size",
            ));
        }
        Ok(ShimCacheEntry {
            position,
            path: String::from_utf16_lossy(&utf16_units(path).collect::<Vec<_>>()),
            last_modified_filetime,
            data: body[data_start..].to_vec(),
        })
    }

    fn header_len(value: &[u8]) -> Result<usize, Error> {
        let first =
            u32_at(value, 0).ok_or_else(|| malformed(0, "value shorter than the 4-byte header"))?;
        let version = match first {
            // Windows 10 and 11 header lengths.
            0x30 | 0x34 => {
                let len = first as usize;
                if len > value.len() {
                    return Err(malformed(0, "header length runs past the end of the value"));
                }
                return Ok(len);
            }
            0xDEAD_BEEF => "Windows XP",
            0xBADC_0FFE => "Windows Server 2003 / Vista / Server 2008",
            0xBADC_0FEE => "Windows 7 / Server 2008 R2",
            // Windows 8.x header length; 8.1 reuses "10ts" with a different entry layout.
            0x80 => match value.get(0x80..0x84) {
                Some(b"00ts") => "Windows 8.0 / Server 2012",
                Some(b"10ts") => "Windows 8.1 / Server 2012 R2",
                _ => "Windows 8.x (unrecognized entry signature)",
            },
            _ => return Err(malformed(0, "unrecognized ShimCache header")),
        };
        Err(Error::UnsupportedFormat(version))
    }

    #[cfg(test)]
    mod tests {
        use super::{ENTRY_HEADER_LEN, ENTRY_SIZE_AT};
        use crate::hive::BIG_DATA_SEGMENT_LEN;
        use crate::tests::{shim_entry, shim_value, utf16};
        use crate::{Error, FILETIME_UNIX_EPOCH, shimcache};

        const HEADER: u32 = 0x34;
        const ENTRY_AT: usize = HEADER as usize;
        const PATH_AT: usize = ENTRY_HEADER_LEN + 2;

        fn fixture() -> Vec<u8> {
            shim_value(
                HEADER,
                &[shim_entry(r"C:\Tools\agent.exe", FILETIME_UNIX_EPOCH, &[])],
            )
        }

        #[test]
        fn validates_each_record_boundary_and_keeps_file_modified_time() {
            let bytes = fixture();
            let parsed = shimcache::parse(&bytes).unwrap();
            assert_eq!(parsed.len(), 1);
            assert_eq!(parsed[0].path, r"C:\Tools\agent.exe");
            assert_eq!(parsed[0].last_modified_filetime, FILETIME_UNIX_EPOCH);
            assert_eq!(
                parsed[0].last_modified().unwrap().to_rfc3339(),
                "1970-01-01T00:00:00+00:00"
            );

            assert!(matches!(
                shimcache::parse(&bytes[..bytes.len() - 1]),
                Err(Error::Malformed { .. })
            ));
            let size_at = ENTRY_AT + ENTRY_SIZE_AT;
            let mut bad = bytes.clone();
            bad[size_at..size_at + 4].copy_from_slice(&u32::MAX.to_le_bytes());
            assert!(matches!(
                shimcache::parse(&bad),
                Err(Error::Malformed { offset, .. }) if offset == size_at
            ));
            let mut bad = bytes.clone();
            bad[ENTRY_AT + ENTRY_HEADER_LEN] = 3;
            assert!(shimcache::parse(&bad).is_err(), "odd UTF-16 path length");
        }

        #[test]
        fn unnormalizable_paths_do_not_discard_later_entries() {
            let bytes = shim_value(
                HEADER,
                &[
                    shim_entry(r"\:\Tools\agent.exe", 0, &[]),
                    shim_entry(r"C:\Tools\agent.exe", FILETIME_UNIX_EPOCH, &[]),
                ],
            );
            let parsed = shimcache::parse(&bytes).unwrap();
            assert_eq!(parsed.len(), 2);
            assert_eq!(parsed[0].normalized_path(), None);
            assert_eq!(parsed[0].last_modified(), None, "0 means no time recorded");
            assert_eq!(
                parsed[1].normalized_path().as_deref(),
                Some(r"c:\tools\agent.exe")
            );
            assert_eq!(parsed[1].position, 1);
        }

        #[test]
        fn keeps_order_data_and_namespace_as_recorded() {
            let bytes = shim_value(
                0x30,
                &[
                    shim_entry(
                        r"\??\C:\Program Files\App\app.exe",
                        FILETIME_UNIX_EPOCH + 10_000_000,
                        &[1, 0, 0, 0],
                    ),
                    shim_entry(
                        r"\Device\HarddiskVolume3\portable.exe",
                        FILETIME_UNIX_EPOCH,
                        &[],
                    ),
                ],
            );
            let parsed = shimcache::parse(&bytes).unwrap();
            assert_eq!(parsed[0].position, 0);
            assert_eq!(parsed[0].path, r"\??\C:\Program Files\App\app.exe");
            assert_eq!(parsed[0].data, [1, 0, 0, 0]);
            assert_eq!(
                parsed[0].last_modified().unwrap().to_rfc3339(),
                "1970-01-01T00:00:01+00:00"
            );
            assert_eq!(
                parsed[0].normalized_path().as_deref(),
                Some(r"c:\program files\app\app.exe")
            );
            assert_eq!(parsed[1].path, r"\Device\HarddiskVolume3\portable.exe");
            assert_eq!(parsed[1].normalized_path(), None);
        }

        #[test]
        fn empty_cache_is_valid() {
            assert_eq!(shimcache::parse(&shim_value(HEADER, &[])).unwrap(), vec![]);
        }

        #[test]
        fn unpaired_surrogate_is_replaced_not_fatal() {
            let mut entry = shim_entry(r"C:\a.exe", 0, &[]);
            let letter_a = PATH_AT + utf16(r"C:\").len();
            entry[letter_a..letter_a + 2].copy_from_slice(&0xD800u16.to_le_bytes());
            let parsed = shimcache::parse(&shim_value(HEADER, &[entry])).unwrap();
            assert_eq!(parsed[0].path, "C:\\\u{FFFD}.exe");
        }

        #[test]
        fn data_length_must_match_entry_size() {
            let mut entry = shim_entry(r"C:\a.exe", 0, &[9, 9]);
            let data_len_at = PATH_AT + utf16(r"C:\a.exe").len() + 8;
            entry[data_len_at..data_len_at + 4].copy_from_slice(&1u32.to_le_bytes());
            assert!(matches!(
                shimcache::parse(&shim_value(HEADER, &[entry])),
                Err(Error::Malformed { reason, .. }) if reason.contains("data length")
            ));
        }

        #[test]
        fn trailing_garbage_is_rejected() {
            let mut bytes = fixture();
            bytes.extend_from_slice(b"junk");
            assert!(matches!(
                shimcache::parse(&bytes),
                Err(Error::Malformed { reason, .. }) if reason.contains("10ts")
            ));
        }

        #[test]
        fn older_formats_are_named_not_misparsed() {
            let cases: [(&[u8], &str); 4] = [
                (&0xDEAD_BEEFu32.to_le_bytes(), "Windows XP"),
                (&0xBADC_0FFEu32.to_le_bytes(), "Vista"),
                (&0xBADC_0FEEu32.to_le_bytes(), "Windows 7"),
                (&[0x80, 0, 0, 0], "Windows 8.x"),
            ];
            for (head, version) in cases {
                match shimcache::parse(head) {
                    Err(Error::UnsupportedFormat(name)) => {
                        assert!(name.contains(version), "{name}")
                    }
                    other => panic!("{version}: {other:?}"),
                }
            }
            let mut win81 = vec![0u8; 0x84];
            win81[0] = 0x80;
            win81[0x80..0x84].copy_from_slice(b"10ts");
            assert_eq!(
                shimcache::parse(&win81),
                Err(Error::UnsupportedFormat("Windows 8.1 / Server 2012 R2"))
            );
            assert!(matches!(
                shimcache::parse(&[0x12, 0, 0, 0]),
                Err(Error::Malformed { offset: 0, .. })
            ));
            assert!(matches!(
                shimcache::parse(&[0x34]),
                Err(Error::Malformed { .. })
            ));
        }

        #[test]
        fn reads_the_cache_from_an_offline_system_hive() {
            use crate::hive::Hive;
            use crate::tests::{Key, build, system_hive};
            let entries: Vec<_> = (0..600)
                .map(|i| shim_entry(&format!(r"C:\Tools\tool{i}.exe"), FILETIME_UNIX_EPOCH, &[]))
                .collect();
            let value = shim_value(HEADER, &entries);
            assert!(value.len() > BIG_DATA_SEGMENT_LEN);
            let hive = Hive::new(build(&system_hive(&value)), &[]).unwrap();
            let parsed = shimcache::from_system_hive(&hive).unwrap();
            assert_eq!(parsed.len(), 600);
            assert_eq!(parsed[599].path, r"C:\Tools\tool599.exe");

            let not_system = Hive::new(build(&Key::new("r")), &[]).unwrap();
            assert!(matches!(
                shimcache::from_system_hive(&not_system),
                Err(Error::Missing(_))
            ));
        }
    }
}

/// Amcache.hve inventory decoding for Windows 10 1709 and later.
pub mod amcache {
    use crate::hive::{Hive, Key, Value};
    use crate::{Error, filetime_to_utc};
    use chrono::{DateTime, Utc};

    const FILE_ID_PREFIX: &str = "0000";
    const SHA1_HEX_LEN: usize = 40;

    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    #[cfg_attr(feature = "serde", derive(serde::Serialize))]
    /// One `Root\InventoryApplicationFile` record: a file Windows inventoried.
    pub struct AmcacheFile {
        /// The record's key name, usually `<file name>|<hash>`; not a path.
        pub key_name: String,
        /// When Windows last updated the record, not when the file ran.
        pub key_last_written_filetime: u64,
        /// `LowerCaseLongPath`.
        pub path: Option<String>,
        /// SHA-1 of only the first 31,457,280 bytes (30 MiB) of the file.
        pub sha1: Option<String>,
        /// `Size` in bytes.
        pub size: Option<u64>,
        /// `Name`.
        pub name: Option<String>,
        /// `OriginalFileName` from the version resource.
        pub original_file_name: Option<String>,
        /// `Publisher` from the version resource; not a verified signer.
        pub publisher: Option<String>,
        /// `Version`.
        pub version: Option<String>,
        /// `ProductName`.
        pub product_name: Option<String>,
        /// `ProductVersion`.
        pub product_version: Option<String>,
        /// `LinkDate`, the PE compile time, as Windows wrote it: `MM/DD/YYYY HH:MM:SS`.
        pub link_date: Option<String>,
        /// `BinaryType`, for example `pe64_amd64`.
        pub binary_type: Option<String>,
        /// `ProgramId`: the [`AmcacheApplication`] this file belongs to.
        pub program_id: Option<String>,
        /// `IsOsComponent`.
        pub is_os_component: Option<bool>,
        /// `Usn`: the file's NTFS update sequence number when inventoried.
        pub usn: Option<u64>,
    }

    impl AmcacheFile {
        /// [`Self::key_last_written_filetime`] in UTC.
        pub fn key_last_written(&self) -> Option<DateTime<Utc>> {
            filetime_to_utc(self.key_last_written_filetime)
        }

        /// The path as a join key; see [`crate::path::normalize`].
        pub fn normalized_path(&self) -> Option<String> {
            crate::path::normalize(self.path.as_deref()?)
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    #[cfg_attr(feature = "serde", derive(serde::Serialize))]
    /// One `Root\InventoryApplication` record: an installed program.
    pub struct AmcacheApplication {
        /// The record's key name, which file records refer to as `ProgramId`.
        pub program_id: String,
        /// When Windows last updated the record.
        pub key_last_written_filetime: u64,
        /// `Name`.
        pub name: Option<String>,
        /// `Version`.
        pub version: Option<String>,
        /// `Publisher`.
        pub publisher: Option<String>,
        /// `InstallDate`, as Windows wrote it: `MM/DD/YYYY HH:MM:SS`.
        pub install_date: Option<String>,
        /// `RootDirPath`: the install folder.
        pub root_dir_path: Option<String>,
        /// `Source`, for example `AddRemoveProgram`.
        pub source: Option<String>,
        /// `UninstallString`.
        pub uninstall_string: Option<String>,
        /// `RegistryKeyPath`: the uninstall key the record came from.
        pub registry_key_path: Option<String>,
    }

    impl AmcacheApplication {
        /// [`Self::key_last_written_filetime`] in UTC.
        pub fn key_last_written(&self) -> Option<DateTime<Utc>> {
            filetime_to_utc(self.key_last_written_filetime)
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    #[cfg_attr(feature = "serde", derive(serde::Serialize))]
    /// The decoded inventory.
    pub struct Amcache {
        /// File records, in stored order.
        pub files: Vec<AmcacheFile>,
        /// Installed-program records, in stored order.
        pub applications: Vec<AmcacheApplication>,
    }

    impl Amcache {
        /// The installed program `file` belongs to, if any.
        pub fn application_for(&self, file: &AmcacheFile) -> Option<&AmcacheApplication> {
            let id = file.program_id.as_deref()?;
            self.applications
                .iter()
                .find(|app| app.program_id.eq_ignore_ascii_case(id))
        }
    }

    /// Decodes the inventory from an opened Amcache.hve.
    pub fn parse(hive: &Hive) -> Result<Amcache, Error> {
        let files = hive.open_key(r"Root\InventoryApplicationFile")?.ok_or(
            Error::UnsupportedFormat(
                "Amcache without Root\\InventoryApplicationFile (layout before Windows 10 1709)",
            ),
        )?;
        let files = files
            .subkeys()?
            .iter()
            .map(decode_file)
            .collect::<Result<_, _>>()?;
        let applications = match hive.open_key(r"Root\InventoryApplication")? {
            Some(apps) => apps
                .subkeys()?
                .iter()
                .map(decode_application)
                .collect::<Result<_, _>>()?,
            None => Vec::new(),
        };
        Ok(Amcache {
            files,
            applications,
        })
    }

    struct Values(Vec<Value>);

    impl Values {
        fn of(key: &Key<'_>) -> Result<Self, Error> {
            key.values().map(Values)
        }

        fn get(&self, name: &str) -> Option<&Value> {
            self.0
                .iter()
                .find(|value| value.name.eq_ignore_ascii_case(name))
        }

        fn text(&self, name: &str) -> Option<String> {
            self.get(name)?.string().filter(|text| !text.is_empty())
        }
    }

    fn decode_file(key: &Key<'_>) -> Result<AmcacheFile, Error> {
        let values = Values::of(key)?;
        let text = |name| values.text(name);
        Ok(AmcacheFile {
            key_name: key.name().to_owned(),
            key_last_written_filetime: key.last_written_filetime(),
            path: text("LowerCaseLongPath"),
            sha1: text("FileId").and_then(|id| sha1_from_file_id(&id)),
            size: values.get("Size").and_then(Value::qword),
            name: text("Name"),
            original_file_name: text("OriginalFileName"),
            publisher: text("Publisher"),
            version: text("Version"),
            product_name: text("ProductName"),
            product_version: text("ProductVersion"),
            link_date: text("LinkDate"),
            binary_type: text("BinaryType"),
            program_id: text("ProgramId"),
            is_os_component: values
                .get("IsOsComponent")
                .and_then(Value::dword)
                .map(|flag| flag != 0),
            usn: values.get("Usn").and_then(Value::qword),
        })
    }

    fn decode_application(key: &Key<'_>) -> Result<AmcacheApplication, Error> {
        let values = Values::of(key)?;
        let text = |name| values.text(name);
        Ok(AmcacheApplication {
            program_id: key.name().to_owned(),
            key_last_written_filetime: key.last_written_filetime(),
            name: text("Name"),
            version: text("Version"),
            publisher: text("Publisher"),
            install_date: text("InstallDate"),
            root_dir_path: text("RootDirPath"),
            source: text("Source"),
            uninstall_string: text("UninstallString"),
            registry_key_path: text("RegistryKeyPath"),
        })
    }

    fn sha1_from_file_id(file_id: &str) -> Option<String> {
        let hash = file_id
            .strip_prefix(FILE_ID_PREFIX)
            .filter(|hash| hash.len() == SHA1_HEX_LEN)
            .unwrap_or(file_id);
        (hash.len() == SHA1_HEX_LEN && hash.bytes().all(|byte| byte.is_ascii_hexdigit()))
            .then(|| hash.to_ascii_lowercase())
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::hive::{BASE_BLOCK_LEN, make_dirty_with_log};
        use crate::tests::{FIXTURE_FILETIME, HASH, Key as K, amcache_key, build};

        #[test]
        fn decodes_files_and_applications() {
            let hive = Hive::new(build(&amcache_key()), &[]).unwrap();
            let amcache = parse(&hive).unwrap();
            assert_eq!(amcache.files.len(), 2);

            let agent = &amcache.files[0];
            assert_eq!(agent.key_name, "agent.exe|1a2b3c4d");
            assert_eq!(agent.path.as_deref(), Some(r"c:\tools\agent.exe"));
            assert_eq!(
                agent.normalized_path().as_deref(),
                Some(r"c:\tools\agent.exe")
            );
            assert_eq!(agent.sha1.as_deref(), Some(HASH));
            assert_eq!(agent.size, Some(123_456));
            assert_eq!(agent.publisher.as_deref(), Some("Example Corp"));
            assert_eq!(agent.link_date.as_deref(), Some("01/02/2024 03:04:05"));
            assert_eq!(agent.is_os_component, Some(false));
            assert_eq!(agent.usn, Some(99));
            assert_eq!(agent.key_last_written_filetime, FIXTURE_FILETIME);

            let sparse = &amcache.files[1];
            assert_eq!(
                (sparse.path.as_ref(), sparse.sha1.as_ref(), sparse.size),
                (None, None, None)
            );
            assert_eq!(sparse.name, None, "empty string counts as absent");

            let app = amcache.application_for(agent).unwrap();
            assert_eq!(app.name.as_deref(), Some("Agent Tool"));
            assert_eq!(app.root_dir_path.as_deref(), Some(r"C:\Tools"));
            assert!(amcache.application_for(sparse).is_none());
        }

        #[test]
        fn layout_checks() {
            let old = K::new("r").child(
                K::new("Root")
                    .child(K::new("File"))
                    .child(K::new("Programs")),
            );
            let hive = Hive::new(build(&old), &[]).unwrap();
            assert!(matches!(parse(&hive), Err(Error::UnsupportedFormat(_))));

            let files_only =
                K::new("r").child(K::new("Root").child(K::new("InventoryApplicationFile")));
            let hive = Hive::new(build(&files_only), &[]).unwrap();
            assert_eq!(parse(&hive).unwrap(), Amcache::default());
        }

        #[test]
        fn newest_record_is_only_found_with_log_replay() {
            let old = K::new("r").child(K::new("Root").child(K::new("InventoryApplicationFile")));
            let mut primary = build(&old);
            let log =
                make_dirty_with_log(&mut primary, 2, &build(&amcache_key())[BASE_BLOCK_LEN..]);

            let without = parse(&Hive::new_ignoring_logs(primary.clone()).unwrap()).unwrap();
            assert!(without.files.is_empty());
            let with = parse(&Hive::new(primary, &[&log]).unwrap()).unwrap();
            assert_eq!(with.files.len(), 2);
        }

        #[test]
        fn file_id_yields_sha1_only_when_well_formed() {
            assert_eq!(
                sha1_from_file_id(&format!("0000{}", HASH.to_uppercase())).as_deref(),
                Some(HASH)
            );
            assert_eq!(sha1_from_file_id(HASH).as_deref(), Some(HASH));
            assert_eq!(sha1_from_file_id(&"x".repeat(40)), None);
            assert_eq!(sha1_from_file_id(&format!("1111{HASH}")), None);
            assert_eq!(sha1_from_file_id(""), None);
        }
    }
}

/// Joining ShimCache and Amcache records by normalized path.
pub mod correlate {
    use crate::amcache::AmcacheFile;
    use crate::shimcache::ShimCacheEntry;
    use std::collections::BTreeMap;

    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    #[cfg_attr(feature = "serde", derive(serde::Serialize))]
    /// Which artifacts recorded a path.
    pub enum Presence {
        /// Recorded by both artifacts.
        Both,
        /// Recorded only in the ShimCache.
        ShimCacheOnly,
        /// Recorded only in Amcache.
        AmcacheOnly,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[cfg_attr(feature = "serde", derive(serde::Serialize))]
    /// A flat record from [`Correlation::csv_rows`].
    pub struct CsvRow<'a> {
        /// Normalized program path.
        pub path: &'a str,
        /// Artifacts containing this path.
        pub presence: Presence,
        /// SHA-1 from the matching [`AmcacheFile`], if recorded.
        pub sha1: Option<&'a str>,
        /// File size in bytes, if recorded.
        pub size: Option<u64>,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    #[cfg_attr(feature = "serde", derive(serde::Serialize))]
    #[cfg_attr(feature = "serde", serde(into = "SerializedProgram<'a>"))]
    /// Everything recorded about one normalized path.
    pub struct Program<'a> {
        /// The join key from [`crate::path::normalize`].
        pub path: String,
        /// Matching ShimCache entries; several if the cache holds several spellings of the path.
        pub shimcache: Vec<&'a ShimCacheEntry>,
        /// Matching Amcache file records.
        pub amcache: Vec<&'a AmcacheFile>,
    }

    impl Program<'_> {
        /// Which artifacts recorded this path.
        pub fn presence(&self) -> Presence {
            match (self.shimcache.is_empty(), self.amcache.is_empty()) {
                (false, false) => Presence::Both,
                (false, true) => Presence::ShimCacheOnly,
                // A Program always has at least one entry.
                (true, _) => Presence::AmcacheOnly,
            }
        }
    }

    #[cfg(feature = "serde")]
    #[derive(serde::Serialize)]
    #[serde(rename = "Program")]
    struct SerializedProgram<'a> {
        path: String,
        presence: Presence,
        shimcache: Vec<&'a ShimCacheEntry>,
        amcache: Vec<&'a AmcacheFile>,
    }

    #[cfg(feature = "serde")]
    impl<'a> From<Program<'a>> for SerializedProgram<'a> {
        fn from(program: Program<'a>) -> Self {
            Self {
                presence: program.presence(),
                path: program.path,
                shimcache: program.shimcache,
                amcache: program.amcache,
            }
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    #[cfg_attr(feature = "serde", derive(serde::Serialize))]
    /// The result of [`correlate`].
    pub struct Correlation<'a> {
        /// One row per normalized path, sorted by path.
        pub programs: Vec<Program<'a>>,
        /// ShimCache entries with no join key, such as device paths and packaged apps.
        pub unmatched_shimcache: Vec<&'a ShimCacheEntry>,
        /// Amcache records with no path or no join key.
        pub unmatched_amcache: Vec<&'a AmcacheFile>,
    }

    impl<'a> Correlation<'a> {
        /// One row per Amcache file or ShimCache-only path in [`Self::programs`], in path order.
        pub fn csv_rows(&self) -> impl Iterator<Item = CsvRow<'_>> {
            self.programs.iter().flat_map(|program| {
                let row = CsvRow {
                    path: &program.path,
                    presence: program.presence(),
                    sha1: None,
                    size: None,
                };
                let shim_only = program.amcache.is_empty().then_some(row);
                program
                    .amcache
                    .iter()
                    .map(move |file| CsvRow {
                        sha1: file.sha1.as_deref(),
                        size: file.size,
                        ..row
                    })
                    .chain(shim_only)
            })
        }

        /// The rows with the given presence, in path order.
        pub fn with_presence(&self, presence: Presence) -> impl Iterator<Item = &Program<'a>> {
            self.programs
                .iter()
                .filter(move |program| program.presence() == presence)
        }
    }

    /// Joins ShimCache entries and Amcache file records by normalized path.
    pub fn correlate<'a>(
        shimcache: &'a [ShimCacheEntry],
        amcache: &'a [AmcacheFile],
    ) -> Correlation<'a> {
        let mut by_path: BTreeMap<String, Program<'a>> = BTreeMap::new();
        let mut result = Correlation::default();
        let empty_program = |path: &String| Program {
            path: path.clone(),
            shimcache: Vec::new(),
            amcache: Vec::new(),
        };
        for entry in shimcache {
            match entry.normalized_path() {
                Some(path) => by_path
                    .entry(path)
                    .or_insert_with_key(empty_program)
                    .shimcache
                    .push(entry),
                None => result.unmatched_shimcache.push(entry),
            }
        }
        for file in amcache {
            match file.normalized_path() {
                Some(path) => by_path
                    .entry(path)
                    .or_insert_with_key(empty_program)
                    .amcache
                    .push(file),
                None => result.unmatched_amcache.push(file),
            }
        }
        result.programs = by_path.into_values().collect();
        result
    }

    #[cfg(test)]
    mod tests {
        use crate::amcache::AmcacheFile;
        use crate::correlate::{Presence, correlate};
        use crate::tests::{HASH, amcache_key, shim_entry, shim_value};
        use crate::{FILETIME_UNIX_EPOCH, shimcache};

        fn amcache_file(path: Option<&str>, sha1: &str) -> AmcacheFile {
            AmcacheFile {
                path: path.map(str::to_owned),
                sha1: Some(sha1.into()),
                ..Default::default()
            }
        }

        #[test]
        fn joins_by_normalized_path_and_reports_what_it_could_not_join() {
            let shim = shimcache::parse(&shim_value(
                0x34,
                &[
                    shim_entry(r"\??\C:\Tools\Both.exe", FILETIME_UNIX_EPOCH, &[]),
                    shim_entry(r"C:\Tools\ShimOnly.exe", 0, &[]),
                    shim_entry(r"\Device\HarddiskVolume3\device.exe", 0, &[]),
                    shim_entry(r"\\?\C:\TOOLS\BOTH.EXE", 0, &[]),
                ],
            ))
            .unwrap();
            let amcache = [
                amcache_file(Some(r"c:\tools\both.exe"), "aa"),
                amcache_file(Some(r"c:\tools\amcacheonly.exe"), "bb"),
                amcache_file(None, "cc"),
            ];

            let result = correlate(&shim, &amcache);

            let rows: Vec<_> = result
                .programs
                .iter()
                .map(|program| (program.path.as_str(), program.presence()))
                .collect();
            assert_eq!(
                rows,
                [
                    (r"c:\tools\amcacheonly.exe", Presence::AmcacheOnly),
                    (r"c:\tools\both.exe", Presence::Both),
                    (r"c:\tools\shimonly.exe", Presence::ShimCacheOnly),
                ]
            );
            let both = result.with_presence(Presence::Both).next().unwrap();
            assert_eq!(
                both.shimcache.len(),
                2,
                "two spellings of one path share a row"
            );
            assert_eq!(both.amcache[0].sha1.as_deref(), Some("aa"));

            assert_eq!(result.unmatched_shimcache.len(), 1);
            assert_eq!(
                result.unmatched_shimcache[0].path,
                r"\Device\HarddiskVolume3\device.exe"
            );
            assert_eq!(result.unmatched_amcache.len(), 1);
            assert_eq!(result.unmatched_amcache[0].sha1.as_deref(), Some("cc"));
        }

        #[test]
        fn empty_inputs_give_empty_result() {
            let result = correlate(&[], &[]);
            assert!(result.programs.is_empty());
            assert_eq!(result.csv_rows().next(), None);
            assert!(result.unmatched_shimcache.is_empty() && result.unmatched_amcache.is_empty());
        }

        #[test]
        fn correlates_artifacts_read_from_synthetic_hives() {
            use crate::amcache;
            use crate::hive::Hive;
            use crate::tests::{build, system_hive};

            let cache = shim_value(
                0x34,
                &[
                    shim_entry(r"\??\C:\Tools\Agent.exe", FILETIME_UNIX_EPOCH, &[]),
                    shim_entry(
                        r"C:\Users\Example\Downloads\setup.exe",
                        FILETIME_UNIX_EPOCH,
                        &[],
                    ),
                ],
            );
            let system = Hive::new(build(&system_hive(&cache)), &[]).unwrap();
            let shim = shimcache::from_system_hive(&system).unwrap();
            let inventory = Hive::new(build(&amcache_key()), &[]).unwrap();
            let inventory = amcache::parse(&inventory).unwrap();

            let result = correlate(&shim, &inventory.files);
            let both = result.with_presence(Presence::Both).next().unwrap();
            assert_eq!(both.path, r"c:\tools\agent.exe");
            assert_eq!(both.amcache[0].sha1.as_deref(), Some(HASH));
            assert_eq!(
                inventory
                    .application_for(both.amcache[0])
                    .unwrap()
                    .name
                    .as_deref(),
                Some("Agent Tool")
            );
            let shim_only: Vec<_> = result
                .with_presence(Presence::ShimCacheOnly)
                .map(|program| program.path.as_str())
                .collect();
            assert_eq!(shim_only, [r"c:\users\example\downloads\setup.exe"]);
            assert_eq!(
                result.unmatched_amcache.len(),
                1,
                "record without LowerCaseLongPath"
            );
        }
    }
}
