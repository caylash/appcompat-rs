use crate::{Error, filetime_to_utc, malformed, u16_at, u32_at, u64_at, utf16_units, write_u32};
use chrono::{DateTime, Utc};
use std::collections::BTreeMap;
use std::ops::Range;
use std::path::Path;
use std::{fs, io};

/// String value type.
pub const REG_SZ: u32 = 1;
/// String containing unexpanded environment variables.
pub const REG_EXPAND_SZ: u32 = 2;
/// Binary value type.
pub const REG_BINARY: u32 = 3;
/// 32-bit little-endian integer.
pub const REG_DWORD: u32 = 4;
/// 64-bit little-endian integer.
pub const REG_QWORD: u32 = 11;

pub(crate) const BASE_BLOCK_LEN: usize = 4096;
pub(crate) const BASE_PRIMARY_SEQUENCE: usize = 0x04;
pub(crate) const BASE_SECONDARY_SEQUENCE: usize = 0x08;
pub(crate) const BASE_TIMESTAMP: usize = 0x0C;
pub(crate) const BASE_MAJOR_VERSION: usize = 0x14;
pub(crate) const BASE_MINOR_VERSION: usize = 0x18;
pub(crate) const BASE_FILE_TYPE: usize = 0x1C;
pub(crate) const BASE_FILE_FORMAT: usize = 0x20;
pub(crate) const BASE_ROOT_CELL: usize = 0x24;
pub(crate) const BASE_BINS_LEN: usize = 0x28;
pub(crate) const BASE_CLUSTERING_FACTOR: usize = 0x2C;
pub(crate) const BASE_FILE_NAME: usize = 0x30;
pub(crate) const BASE_FILE_NAME_LEN: usize = 64;
pub(crate) const BASE_FLAGS: usize = 0x90;
pub(crate) const BASE_CHECKSUM: usize = 0x1FC;
pub(crate) const PRIMARY_FILE: u32 = 0;
pub(crate) const LOG_FILE: u32 = 6;

pub(crate) const BIN_ALIGNMENT: usize = 4096;
pub(crate) const HBIN_OFFSET: usize = 0x04;
pub(crate) const HBIN_SIZE: usize = 0x08;
pub(crate) const HBIN_HEADER_LEN: usize = 32;
pub(crate) const CELL_ALIGNMENT: usize = 8;

pub(crate) const NK_FLAGS: usize = 0x02;
pub(crate) const NK_LAST_WRITTEN: usize = 0x04;
pub(crate) const NK_PARENT: usize = 0x10;
pub(crate) const NK_SUBKEY_COUNT: usize = 0x14;
pub(crate) const NK_SUBKEY_LIST: usize = 0x1C;
pub(crate) const NK_VALUE_COUNT: usize = 0x24;
pub(crate) const NK_VALUE_LIST: usize = 0x28;
pub(crate) const NK_NAME_LEN: usize = 0x48;
pub(crate) const NK_NAME: usize = 0x4C;
pub(crate) const NK_ROOT: u16 = 0x0004;
pub(crate) const NK_COMPRESSED_NAME: u16 = 0x0020;

pub(crate) const VK_NAME_LEN: usize = 0x02;
pub(crate) const VK_DATA_LEN: usize = 0x04;
pub(crate) const VK_DATA: usize = 0x08;
pub(crate) const VK_TYPE: usize = 0x0C;
pub(crate) const VK_FLAGS: usize = 0x10;
pub(crate) const VK_NAME: usize = 0x14;
pub(crate) const VK_COMPRESSED_NAME: u16 = 0x0001;
pub(crate) const VK_DATA_INLINE: u32 = 0x8000_0000;
pub(crate) const VK_INLINE_DATA_MAX: usize = 4;

pub(crate) const BIG_DATA_SEGMENT_LEN: usize = 16344;
const BIG_DATA_MIN_MINOR_VERSION: u32 = 4;

#[derive(Debug, Clone)]
/// An opened hive. Keys and values are decoded on demand.
pub struct Hive {
    bytes: Vec<u8>,
    /// (offset from the first hive bin, signed size), sorted by offset.
    cells: Vec<(u32, i32)>,
    root: u32,
    minor_version: u32,
    replayed_log_entries: usize,
}

impl Hive {
    /// Opens a hive from bytes, replaying `logs` (`.LOG1`/`.LOG2` contents) if it is dirty.
    pub fn new(primary: Vec<u8>, logs: &[&[u8]]) -> Result<Self, Error> {
        validate_base_block(&primary, PRIMARY_FILE)?;
        if !is_dirty(&primary) {
            return Self::index(primary, 0);
        }
        if logs.is_empty() {
            return Err(Error::DirtyHive);
        }
        let (bytes, applied) = replay(primary, logs)?;
        Self::index(bytes, applied)
    }

    /// Reads a hive file and replays any `.LOG1`/`.LOG2` files next to it.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, Error> {
        let path = path.as_ref();
        let primary = fs::read(path).map_err(|error| Error::Io(error.kind()))?;
        let mut logs = Vec::new();
        for suffix in [".LOG1", ".LOG2"] {
            let mut log_path = path.as_os_str().to_owned();
            log_path.push(suffix);
            match fs::read(&log_path) {
                Ok(log) => logs.push(log),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(Error::Io(error.kind())),
            }
        }
        let logs: Vec<&[u8]> = logs.iter().map(Vec::as_slice).collect();
        Self::new(primary, &logs)
    }

    /// Opens a hive as it is, even if dirty; changes that exist only in its logs are missing.
    pub fn new_ignoring_logs(primary: Vec<u8>) -> Result<Self, Error> {
        validate_base_block(&primary, PRIMARY_FILE)?;
        Self::index(primary, 0)
    }

    /// How many transaction-log entries were replayed (0 for a clean hive).
    pub fn replayed_log_entries(&self) -> usize {
        self.replayed_log_entries
    }

    /// The root key.
    pub fn root(&self) -> Result<Key<'_>, Error> {
        let root = self.key(self.root)?;
        if root.flags & NK_ROOT == 0 {
            return Err(malformed_cell(
                self.root,
                "root key is not flagged as the hive root",
            ));
        }
        Ok(root)
    }

    /// The key at a backslash-separated path below the root, matched case-insensitively.
    pub fn open_key(&self, path: &str) -> Result<Option<Key<'_>>, Error> {
        let mut key = self.root()?;
        for part in path.split('\\').filter(|part| !part.is_empty()) {
            match key.subkey(part)? {
                Some(next) => key = next,
                None => return Ok(None),
            }
        }
        Ok(Some(key))
    }

    fn index(bytes: Vec<u8>, replayed_log_entries: usize) -> Result<Self, Error> {
        let field = |at| u32_at(&bytes, at).ok_or(malformed(at, "truncated base block"));
        let bins_end = BASE_BLOCK_LEN
            .checked_add(field(BASE_BINS_LEN)? as usize)
            .filter(|end| *end <= bytes.len())
            .ok_or(malformed(
                BASE_BINS_LEN,
                "hive bins size runs past the end of the file",
            ))?;
        let root = field(BASE_ROOT_CELL)?;
        let minor_version = field(BASE_MINOR_VERSION)?;
        let mut cells = Vec::new();
        let mut bin = BASE_BLOCK_LEN;
        while bin < bins_end {
            bin = index_bin(&bytes, bin, bins_end, &mut cells)?;
        }
        Ok(Hive {
            bytes,
            cells,
            root,
            minor_version,
            replayed_log_entries,
        })
    }

    fn cell(&self, offset: u32) -> Result<&[u8], Error> {
        let index = self
            .cells
            .binary_search_by_key(&offset, |cell| cell.0)
            .map_err(|_| malformed_cell(offset, "offset does not point to the start of a cell"))?;
        let size = self.cells[index].1;
        if size >= 0 {
            return Err(malformed_cell(
                offset,
                "offset points to a free (unallocated) cell",
            ));
        }
        let start = BASE_BLOCK_LEN + offset as usize;
        Ok(&self.bytes[start + 4..start + size.unsigned_abs() as usize])
    }

    fn key(&self, offset: u32) -> Result<Key<'_>, Error> {
        let data = self.cell(offset)?;
        if data.get(..2) != Some(b"nk") || data.len() < NK_NAME {
            return Err(malformed_cell(offset, "expected an `nk` key record"));
        }
        let flags = u16_at(data, NK_FLAGS).unwrap_or(0);
        let name_len = u16_at(data, NK_NAME_LEN).unwrap_or(0) as usize;
        let name = data.get(NK_NAME..NK_NAME + name_len).ok_or(malformed_cell(
            offset,
            "key name runs past the end of its cell",
        ))?;
        let name = decode_name(name, flags & NK_COMPRESSED_NAME != 0);
        if name.contains(['\\', '\0']) {
            return Err(malformed_cell(
                offset,
                "key name contains a backslash or NUL",
            ));
        }
        Ok(Key {
            hive: self,
            offset,
            data,
            flags,
            name,
        })
    }

    fn subkey_offsets(
        &self,
        list: u32,
        out: &mut Vec<u32>,
        allow_index: bool,
    ) -> Result<(), Error> {
        let data = self.cell(list)?;
        let count = u16_at(data, 2).ok_or(malformed_cell(list, "truncated subkey list"))? as usize;
        // lf and lh lists follow each offset with a 4-byte name hint or hash.
        let stride = match data.get(..2) {
            Some(b"li") => 4,
            Some(b"ri") if allow_index => 4,
            Some(b"lf" | b"lh") => 8,
            _ => return Err(malformed_cell(list, "expected an li/lf/lh/ri subkey list")),
        };
        if data.len() < 4 + count * stride {
            return Err(malformed_cell(
                list,
                "subkey list runs past the end of its cell",
            ));
        }
        for item in 0..count {
            let offset = u32_at(data, 4 + item * stride).unwrap_or(0);
            if data.get(..2) == Some(b"ri") {
                // An ri index holds lists, never another index.
                self.subkey_offsets(offset, out, false)?;
            } else {
                out.push(offset);
            }
        }
        Ok(())
    }

    fn value(&self, offset: u32) -> Result<Value, Error> {
        let record = self.cell(offset)?;
        if record.get(..2) != Some(b"vk") || record.len() < VK_NAME {
            return Err(malformed_cell(offset, "expected a `vk` value record"));
        }
        let name_len = u16_at(record, VK_NAME_LEN).unwrap_or(0) as usize;
        let stored_len = u32_at(record, VK_DATA_LEN).unwrap_or(0);
        let flags = u16_at(record, VK_FLAGS).unwrap_or(0);
        let name = record
            .get(VK_NAME..VK_NAME + name_len)
            .ok_or(malformed_cell(
                offset,
                "value name runs past the end of its cell",
            ))?;
        let len = (stored_len & !VK_DATA_INLINE) as usize;
        let data = if stored_len & VK_DATA_INLINE != 0 {
            if len > VK_INLINE_DATA_MAX {
                return Err(malformed_cell(
                    offset,
                    "inline value data longer than 4 bytes",
                ));
            }
            record[VK_DATA..VK_DATA + len].to_vec()
        } else if len == 0 {
            Vec::new()
        } else {
            self.value_data(u32_at(record, VK_DATA).unwrap_or(0), len)?
        };
        Ok(Value {
            name: decode_name(name, flags & VK_COMPRESSED_NAME != 0),
            data_type: u32_at(record, VK_TYPE).unwrap_or(0),
            data,
        })
    }

    fn value_data(&self, offset: u32, len: usize) -> Result<Vec<u8>, Error> {
        let cell = self.cell(offset)?;
        if len > BIG_DATA_SEGMENT_LEN
            && self.minor_version >= BIG_DATA_MIN_MINOR_VERSION
            && cell.get(..2) == Some(b"db")
        {
            return self.big_data(offset, cell, len);
        }
        cell.get(..len).map(<[u8]>::to_vec).ok_or(malformed_cell(
            offset,
            "value data runs past the end of its cell",
        ))
    }

    fn big_data(&self, offset: u32, db: &[u8], len: usize) -> Result<Vec<u8>, Error> {
        let count =
            u16_at(db, 2).ok_or(malformed_cell(offset, "truncated big-data record"))? as usize;
        let list_offset =
            u32_at(db, 4).ok_or(malformed_cell(offset, "truncated big-data record"))?;
        let list = self.cell(list_offset)?;
        if list.len() < count * 4 {
            return Err(malformed_cell(
                list_offset,
                "big-data segment list runs past its cell",
            ));
        }
        // Grow only as segments validate, so a forged size cannot force a huge allocation.
        let mut out = Vec::new();
        for item in 0..count {
            let segment_offset = u32_at(list, item * 4).unwrap_or(0);
            let segment = self.cell(segment_offset)?;
            let take = (len - out.len()).min(BIG_DATA_SEGMENT_LEN);
            out.extend_from_slice(segment.get(..take).ok_or(malformed_cell(
                segment_offset,
                "big-data segment shorter than expected",
            ))?);
            if out.len() == len {
                return Ok(out);
            }
        }
        Err(malformed_cell(
            offset,
            "big-data segments hold less data than the value size",
        ))
    }
}

fn index_bin(
    bytes: &[u8],
    bin: usize,
    bins_end: usize,
    cells: &mut Vec<(u32, i32)>,
) -> Result<usize, Error> {
    if bytes.get(bin..bin + 4) != Some(b"hbin") {
        return Err(malformed(bin, "expected `hbin` signature"));
    }
    if u32_at(bytes, bin + HBIN_OFFSET).map(|at| at as usize) != Some(bin - BASE_BLOCK_LEN) {
        return Err(malformed(
            bin + HBIN_OFFSET,
            "hive bin offset does not match its position",
        ));
    }
    let size = u32_at(bytes, bin + HBIN_SIZE)
        .ok_or(malformed(bin + HBIN_SIZE, "truncated hive bin header"))? as usize;
    if size < BIN_ALIGNMENT || size % BIN_ALIGNMENT != 0 || size > bins_end - bin {
        return Err(malformed(bin + HBIN_SIZE, "invalid hive bin size"));
    }
    let bin_end = bin + size;
    let mut cell = bin + HBIN_HEADER_LEN;
    while cell < bin_end {
        let signed = u32_at(bytes, cell).ok_or(malformed(cell, "truncated cell size"))? as i32;
        let len = signed.checked_abs().unwrap_or(0) as usize;
        // The minimum length also stops a zero size from looping forever.
        if len < CELL_ALIGNMENT || len % CELL_ALIGNMENT != 0 || len > bin_end - cell {
            return Err(malformed(cell, "invalid cell size"));
        }
        cells.push(((cell - BASE_BLOCK_LEN) as u32, signed));
        cell += len;
    }
    Ok(bin_end)
}

#[derive(Debug, Clone)]
/// A registry key.
pub struct Key<'h> {
    hive: &'h Hive,
    pub(crate) offset: u32,
    data: &'h [u8],
    flags: u16,
    name: String,
}

impl<'h> Key<'h> {
    /// The key's name, without its path.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Raw FILETIME of the key's last write.
    pub fn last_written_filetime(&self) -> u64 {
        u64_at(self.data, NK_LAST_WRITTEN).unwrap_or(0)
    }

    /// [`Self::last_written_filetime`] in UTC.
    pub fn last_written(&self) -> Option<DateTime<Utc>> {
        filetime_to_utc(self.last_written_filetime())
    }

    /// The subkeys, in stored order.
    pub fn subkeys(&self) -> Result<Vec<Key<'h>>, Error> {
        let count = u32_at(self.data, NK_SUBKEY_COUNT).unwrap_or(0) as usize;
        if count == 0 {
            return Ok(Vec::new());
        }
        let mut offsets = Vec::new();
        let list = u32_at(self.data, NK_SUBKEY_LIST).unwrap_or(0);
        self.hive.subkey_offsets(list, &mut offsets, true)?;
        if offsets.len() != count {
            return Err(malformed_cell(
                self.offset,
                "subkey count does not match its subkey list",
            ));
        }
        let mut sorted = offsets.clone();
        sorted.sort_unstable();
        if sorted.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(malformed_cell(
                self.offset,
                "subkey list names the same key twice",
            ));
        }
        // Unique listings that name their real parent make loops in the key tree impossible.
        offsets
            .into_iter()
            .map(|offset| {
                let key = self.hive.key(offset)?;
                if offset == self.hive.root || u32_at(key.data, NK_PARENT) != Some(self.offset) {
                    return Err(malformed_cell(
                        offset,
                        "subkey does not name its listing key as parent",
                    ));
                }
                Ok(key)
            })
            .collect()
    }

    /// The subkey with this name, matched case-insensitively.
    pub fn subkey(&self, name: &str) -> Result<Option<Key<'h>>, Error> {
        Ok(self
            .subkeys()?
            .into_iter()
            .find(|key| same_name(&key.name, name)))
    }

    /// The values, in stored order.
    pub fn values(&self) -> Result<Vec<Value>, Error> {
        let count = u32_at(self.data, NK_VALUE_COUNT).unwrap_or(0) as usize;
        if count == 0 {
            return Ok(Vec::new());
        }
        let list_offset = u32_at(self.data, NK_VALUE_LIST).unwrap_or(0);
        let list = self.hive.cell(list_offset)?;
        if count
            .checked_mul(4)
            .is_none_or(|needed| list.len() < needed)
        {
            return Err(malformed_cell(
                list_offset,
                "value list runs past the end of its cell",
            ));
        }
        (0..count)
            .map(|item| self.hive.value(u32_at(list, item * 4).unwrap_or(0)))
            .collect()
    }

    /// The value with this name, matched case-insensitively; `""` is the default value.
    pub fn value(&self, name: &str) -> Result<Option<Value>, Error> {
        Ok(self
            .values()?
            .into_iter()
            .find(|value| same_name(&value.name, name)))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// A registry value with its raw data.
pub struct Value {
    /// The value name; empty for the key's default value.
    pub name: String,
    /// The `REG_*` type as stored; Windows does not enforce it.
    pub data_type: u32,
    /// The raw data.
    pub data: Vec<u8>,
}

impl Value {
    /// The text of a `REG_SZ` or `REG_EXPAND_SZ`, up to the first NUL.
    pub fn string(&self) -> Option<String> {
        if self.data_type != REG_SZ && self.data_type != REG_EXPAND_SZ {
            return None;
        }
        let units: Vec<u16> = utf16_units(&self.data)
            .take_while(|unit| *unit != 0)
            .collect();
        Some(String::from_utf16_lossy(&units))
    }

    /// The number in a `REG_DWORD`.
    pub fn dword(&self) -> Option<u32> {
        (self.data_type == REG_DWORD)
            .then(|| u32_at(&self.data, 0))
            .flatten()
    }

    /// The number in a `REG_QWORD`.
    pub fn qword(&self) -> Option<u64> {
        (self.data_type == REG_QWORD)
            .then(|| u64_at(&self.data, 0))
            .flatten()
    }
}

pub(crate) fn validate_base_block(bytes: &[u8], file_type: u32) -> Result<(), Error> {
    let field = |at: usize| u32_at(bytes, at);
    if bytes.len() < BASE_CHECKSUM + 4 || bytes.get(..4) != Some(b"regf") {
        return Err(malformed(0, "missing `regf` signature"));
    }
    if field(BASE_MAJOR_VERSION) != Some(1) || !matches!(field(BASE_MINOR_VERSION), Some(3..=6)) {
        return Err(Error::UnsupportedFormat(
            "registry hive version other than 1.3 to 1.6",
        ));
    }
    if field(BASE_FILE_TYPE) != Some(file_type)
        || field(BASE_FILE_FORMAT) != Some(1)
        || field(BASE_CLUSTERING_FACTOR) != Some(1)
    {
        return Err(malformed(
            BASE_FILE_TYPE,
            "unexpected file type, format or clustering factor",
        ));
    }
    if Some(base_block_checksum(bytes)) != field(BASE_CHECKSUM) {
        return Err(malformed(BASE_CHECKSUM, "base block checksum mismatch"));
    }
    if file_type == PRIMARY_FILE && bytes.len() < BASE_BLOCK_LEN {
        return Err(malformed(0, "file shorter than the 4096-byte base block"));
    }
    Ok(())
}

pub(crate) fn base_block_checksum(bytes: &[u8]) -> u32 {
    let sum = bytes[..BASE_CHECKSUM].chunks_exact(4).fold(0, |sum, word| {
        sum ^ u32::from_le_bytes([word[0], word[1], word[2], word[3]])
    });
    match sum {
        0 => 1,
        u32::MAX => u32::MAX - 1,
        sum => sum,
    }
}

fn is_dirty(bytes: &[u8]) -> bool {
    u32_at(bytes, BASE_PRIMARY_SEQUENCE) != u32_at(bytes, BASE_SECONDARY_SEQUENCE)
}

/// Compressed names store one Latin-1 byte per character; others are UTF-16LE.
fn decode_name(bytes: &[u8], compressed: bool) -> String {
    if compressed {
        bytes.iter().map(|&byte| char::from(byte)).collect()
    } else {
        String::from_utf16_lossy(&utf16_units(bytes).collect::<Vec<_>>())
    }
}

fn same_name(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b) || a.to_lowercase() == b.to_lowercase()
}

/// Reports a hive-bin-relative cell offset as a file offset.
fn malformed_cell(offset: u32, reason: &'static str) -> Error {
    malformed(BASE_BLOCK_LEN + offset as usize, reason)
}

pub(crate) const LOG_BASE_BLOCK_LEN: usize = 512;
const LOG_SECTOR: usize = 512;
pub(crate) const ENTRY_SIZE: usize = 0x04;
pub(crate) const ENTRY_FLAGS: usize = 0x08;
pub(crate) const ENTRY_SEQUENCE: usize = 0x0C;
pub(crate) const ENTRY_BINS_LEN: usize = 0x10;
pub(crate) const ENTRY_PAGE_COUNT: usize = 0x14;
pub(crate) const ENTRY_PAGES_HASH: usize = 0x18;
pub(crate) const ENTRY_HEADER_HASH: usize = 0x20;
pub(crate) const ENTRY_PAGE_REFS: usize = 0x28;
pub(crate) const PAGE_REF_LEN: usize = 8;
const KTM_LOCKED: u32 = 1;
const MARVIN32_SEED: u64 = 0x82EF_4D88_7A4E_55C5;
// shortcut: a forged log can claim any hive size, so cap it far above real hives, raise if one ever exceeds it.
const MAX_REPLAYED_LEN: usize = 512 << 20;

struct LogEntry<'a> {
    data: &'a [u8],
    bins_len: usize,
    flags: u32,
    pages: Vec<(usize, &'a [u8])>,
}

pub(crate) fn replay(mut hive: Vec<u8>, logs: &[&[u8]]) -> Result<(Vec<u8>, usize), Error> {
    let primary = u32_at(&hive, BASE_PRIMARY_SEQUENCE).unwrap_or(0);
    let secondary = u32_at(&hive, BASE_SECONDARY_SEQUENCE).unwrap_or(0);
    if secondary.checked_add(1) != Some(primary) {
        return Err(Error::Replay(
            "dirty hive sequence numbers are not one write apart",
        ));
    }
    let entries = merge_logs(&hive, logs)?;
    let first = *entries
        .keys()
        .next()
        .ok_or(Error::Replay("no log entries apply to this hive"))?;
    // Logs can run ahead of the primary file, but never start before its last complete write.
    if first < secondary {
        return Err(Error::Replay(
            "log chain starts before the hive's last complete write",
        ));
    }
    let mut expected = first;
    let mut applied = 0;
    for (sequence, entry) in entries {
        if sequence != expected {
            return Err(Error::Replay("gap in the log sequence numbers"));
        }
        apply(&mut hive, entry)?;
        expected = sequence
            .checked_add(1)
            .ok_or(Error::Replay("log sequence number wraps around"))?;
        applied += 1;
    }
    let last = expected - 1;
    if last < primary {
        return Err(Error::Replay(
            "logs end before the pending write is complete",
        ));
    }
    write_u32(&mut hive, BASE_PRIMARY_SEQUENCE, last);
    write_u32(&mut hive, BASE_SECONDARY_SEQUENCE, last);
    let checksum = base_block_checksum(&hive);
    write_u32(&mut hive, BASE_CHECKSUM, checksum);
    Ok((hive, applied))
}

fn merge_logs<'a>(hive: &[u8], logs: &[&'a [u8]]) -> Result<BTreeMap<u32, LogEntry<'a>>, Error> {
    let mut merged: BTreeMap<u32, LogEntry<'a>> = BTreeMap::new();
    for &log in logs {
        for (sequence, entry) in log_entries(hive, log)? {
            match merged.get(&sequence) {
                Some(previous) if previous.data != entry.data => {
                    return Err(Error::Replay("the two logs disagree about the same entry"));
                }
                Some(_) => {}
                None => {
                    merged.insert(sequence, entry);
                }
            }
        }
    }
    Ok(merged)
}

fn apply(hive: &mut Vec<u8>, entry: LogEntry<'_>) -> Result<(), Error> {
    let size = BASE_BLOCK_LEN
        .checked_add(entry.bins_len)
        .filter(|size| *size <= MAX_REPLAYED_LEN)
        .ok_or(Error::Replay(
            "replayed hive would exceed the 512 MiB limit",
        ))?;
    hive.resize(size, 0);
    for (offset, bytes) in entry.pages {
        let start = BASE_BLOCK_LEN + offset;
        hive[start..start + bytes.len()].copy_from_slice(bytes);
    }
    write_u32(hive, BASE_BINS_LEN, entry.bins_len as u32);
    let flags = (u32_at(hive, BASE_FLAGS).unwrap_or(0) & !KTM_LOCKED) | entry.flags;
    write_u32(hive, BASE_FLAGS, flags);
    Ok(())
}

fn log_entries<'a>(hive: &[u8], log: &'a [u8]) -> Result<BTreeMap<u32, LogEntry<'a>>, Error> {
    validate_base_block(log, LOG_FILE)
        .map_err(|_| Error::Replay("log base block is invalid or not a Windows 8.1+ log"))?;
    let same = |range: Range<usize>| hive.get(range.clone()) == log.get(range);
    if u32_at(log, BASE_PRIMARY_SEQUENCE) != u32_at(log, BASE_SECONDARY_SEQUENCE)
        || !same(BASE_TIMESTAMP..BASE_FILE_TYPE)
        || !same(BASE_ROOT_CELL..BASE_ROOT_CELL + 4)
        || !same(BASE_FILE_NAME..BASE_FILE_NAME + BASE_FILE_NAME_LEN)
    {
        return Err(Error::Replay("log does not belong to this hive"));
    }
    let mut entries = BTreeMap::new();
    let mut expected = u32_at(log, BASE_PRIMARY_SEQUENCE).unwrap_or(0);
    if expected < u32_at(hive, BASE_SECONDARY_SEQUENCE).unwrap_or(0) {
        return Ok(entries);
    }
    let mut cursor = LOG_BASE_BLOCK_LEN;
    while log.get(cursor..cursor.saturating_add(4)) == Some(b"HvLE") {
        let size = u32_at(log, cursor + ENTRY_SIZE).unwrap_or(0) as usize;
        if size < LOG_SECTOR || size % LOG_SECTOR != 0 {
            return Err(Error::Replay("log entry size is not a multiple of 512"));
        }
        let data = cursor
            .checked_add(size)
            .and_then(|end| log.get(cursor..end))
            .ok_or(Error::Replay("log entry runs past the end of the log"))?;
        let sequence = u32_at(data, ENTRY_SEQUENCE).unwrap_or(0);
        // Log files are reused, so older entries at the tail are leftovers, not part of the chain.
        if sequence < expected {
            break;
        }
        if sequence != expected {
            return Err(Error::Replay("gap in the log sequence numbers"));
        }
        entries.insert(sequence, parse_entry(data)?);
        expected = sequence
            .checked_add(1)
            .ok_or(Error::Replay("log sequence number wraps around"))?;
        cursor += size;
    }
    Ok(entries)
}

fn parse_entry(data: &[u8]) -> Result<LogEntry<'_>, Error> {
    if marvin32(&data[ENTRY_PAGE_REFS..]) != u64_at(data, ENTRY_PAGES_HASH).unwrap_or(0)
        || marvin32(&data[..ENTRY_HEADER_HASH]) != u64_at(data, ENTRY_HEADER_HASH).unwrap_or(0)
    {
        return Err(Error::Replay(
            "log entry hash mismatch (torn or corrupt write)",
        ));
    }
    let bins_len = u32_at(data, ENTRY_BINS_LEN).unwrap_or(0) as usize;
    let count = u32_at(data, ENTRY_PAGE_COUNT).unwrap_or(0) as usize;
    let flags = u32_at(data, ENTRY_FLAGS).unwrap_or(0);
    if bins_len == 0
        || bins_len % BIN_ALIGNMENT != 0
        || count == 0
        || flags & !KTM_LOCKED != 0
        || count > (data.len() - ENTRY_PAGE_REFS) / PAGE_REF_LEN
    {
        return Err(Error::Replay("invalid log entry header"));
    }
    Ok(LogEntry {
        data,
        bins_len,
        flags,
        pages: dirty_pages(data, bins_len, count)?,
    })
}

fn dirty_pages(data: &[u8], bins_len: usize, count: usize) -> Result<Vec<(usize, &[u8])>, Error> {
    let mut payload = ENTRY_PAGE_REFS + count * PAGE_REF_LEN;
    let mut pages = Vec::with_capacity(count);
    for item in 0..count {
        let reference = ENTRY_PAGE_REFS + item * PAGE_REF_LEN;
        let offset = u32_at(data, reference).unwrap_or(0) as usize;
        let length = u32_at(data, reference + 4).unwrap_or(0) as usize;
        let in_range = offset
            .checked_add(length)
            .is_some_and(|end| end <= bins_len);
        if length == 0 || offset % LOG_SECTOR != 0 || length % LOG_SECTOR != 0 || !in_range {
            return Err(Error::Replay("dirty page outside the hive bins"));
        }
        let bytes = payload
            .checked_add(length)
            .and_then(|end| data.get(payload..end))
            .ok_or(Error::Replay("dirty page data runs past the log entry"))?;
        pages.push((offset, bytes));
        payload += length;
    }
    pages.sort_by_key(|(offset, _)| *offset);
    if pages
        .windows(2)
        .any(|pair| pair[0].0 + pair[0].1.len() > pair[1].0)
    {
        return Err(Error::Replay("overlapping dirty pages"));
    }
    Ok(pages)
}

fn marvin32(bytes: &[u8]) -> u64 {
    marvin32_seeded(MARVIN32_SEED, bytes)
}

/// Returns the state as `hi << 32 | lo`, the order the log stores it in.
fn marvin32_seeded(seed: u64, bytes: &[u8]) -> u64 {
    fn mix(lo: &mut u32, hi: &mut u32) {
        *hi ^= *lo;
        *lo = lo.rotate_left(20).wrapping_add(*hi);
        *hi = hi.rotate_left(9) ^ *lo;
        *lo = lo.rotate_left(27).wrapping_add(*hi);
        *hi = hi.rotate_left(19);
    }
    let (mut lo, mut hi) = (seed as u32, (seed >> 32) as u32);
    let mut words = bytes.chunks_exact(4);
    for word in &mut words {
        lo = lo.wrapping_add(u32::from_le_bytes([word[0], word[1], word[2], word[3]]));
        mix(&mut lo, &mut hi);
    }
    let tail = words.remainder();
    let mut last = [0u8; 4];
    last[..tail.len()].copy_from_slice(tail);
    last[tail.len()] = 0x80;
    lo = lo.wrapping_add(u32::from_le_bytes(last));
    mix(&mut lo, &mut hi);
    mix(&mut lo, &mut hi);
    (u64::from(hi) << 32) | u64::from(lo)
}

/// Makes `hive` dirty at `sequence` and returns a log whose one entry writes `bins`.
#[cfg(test)]
pub(crate) fn make_dirty_with_log(hive: &mut [u8], sequence: u32, bins: &[u8]) -> Vec<u8> {
    write_u32(hive, BASE_PRIMARY_SEQUENCE, sequence);
    write_u32(hive, BASE_SECONDARY_SEQUENCE, sequence - 1);
    let checksum = base_block_checksum(hive);
    write_u32(hive, BASE_CHECKSUM, checksum);
    let mut log = hive[..LOG_BASE_BLOCK_LEN].to_vec();
    write_u32(&mut log, BASE_SECONDARY_SEQUENCE, sequence);
    write_u32(&mut log, BASE_FILE_TYPE, LOG_FILE);
    let checksum = base_block_checksum(&log);
    write_u32(&mut log, BASE_CHECKSUM, checksum);
    let pages_at = ENTRY_PAGE_REFS + PAGE_REF_LEN;
    let size = (pages_at + bins.len()).next_multiple_of(LOG_SECTOR);
    let mut entry = vec![0; size];
    entry[..4].copy_from_slice(b"HvLE");
    write_u32(&mut entry, ENTRY_SIZE, size as u32);
    write_u32(&mut entry, ENTRY_SEQUENCE, sequence);
    let bins_len = bins.len().next_multiple_of(BIN_ALIGNMENT);
    write_u32(&mut entry, ENTRY_BINS_LEN, bins_len as u32);
    write_u32(&mut entry, ENTRY_PAGE_COUNT, 1);
    write_u32(&mut entry, ENTRY_PAGE_REFS + 4, bins.len() as u32);
    entry[pages_at..pages_at + bins.len()].copy_from_slice(bins);
    log.extend(entry);
    rehash_first_entry(&mut log);
    log
}

#[cfg(test)]
pub(crate) fn rehash_first_entry(log: &mut [u8]) {
    let size = u32_at(log, LOG_BASE_BLOCK_LEN + ENTRY_SIZE).unwrap_or(0) as usize;
    let Some(entry) = LOG_BASE_BLOCK_LEN
        .checked_add(size)
        .filter(|end| *end <= log.len() && size >= ENTRY_PAGE_REFS)
        .map(|end| &mut log[LOG_BASE_BLOCK_LEN..end])
    else {
        return;
    };
    let pages_hash = marvin32(&entry[ENTRY_PAGE_REFS..]);
    entry[ENTRY_PAGES_HASH..ENTRY_HEADER_HASH].copy_from_slice(&pages_hash.to_le_bytes());
    let header_hash = marvin32(&entry[..ENTRY_HEADER_HASH]);
    entry[ENTRY_HEADER_HASH..ENTRY_PAGE_REFS].copy_from_slice(&header_hash.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{Key, build};

    const ENTRY: usize = LOG_BASE_BLOCK_LEN;
    const PAGE: usize = ENTRY + ENTRY_PAGE_REFS + PAGE_REF_LEN;

    fn fixture() -> (Vec<u8>, Vec<u8>) {
        let mut hive = build(&Key::new("ROOT"));
        let bins = hive[BASE_BLOCK_LEN..].to_vec();
        let log = make_dirty_with_log(&mut hive, 2, &bins);
        (hive, log)
    }

    fn set_sequences(hive: &mut [u8], primary: u32, secondary: u32) {
        write_u32(hive, BASE_PRIMARY_SEQUENCE, primary);
        write_u32(hive, BASE_SECONDARY_SEQUENCE, secondary);
        let checksum = base_block_checksum(hive);
        write_u32(hive, BASE_CHECKSUM, checksum);
    }

    #[test]
    fn delayed_primary_writes_accept_a_newer_log_start_but_not_gaps_or_stale_tails() {
        let (mut hive, _) = fixture();
        set_sequences(&mut hive, 101, 100);
        let mut bins = hive[BASE_BLOCK_LEN..].to_vec();
        bins[128] = 0x5a;
        let mut scratch = hive.clone();
        let first = make_dirty_with_log(&mut scratch, 400, &bins);
        let second = make_dirty_with_log(&mut scratch, 401, &bins);
        let (recovered, count) = replay(hive.clone(), &[&second, &first]).unwrap();
        assert_eq!(count, 2);
        assert_eq!(u32_at(&recovered, BASE_PRIMARY_SEQUENCE), Some(401));
        assert_eq!(u32_at(&recovered, BASE_SECONDARY_SEQUENCE), Some(401));
        assert_eq!(recovered[BASE_BLOCK_LEN + 128], 0x5a);

        let gap = make_dirty_with_log(&mut scratch, 402, &bins);
        assert!(replay(hive.clone(), &[&first, &gap]).is_err());
        let mut stale = make_dirty_with_log(&mut scratch, 99, &bins);
        stale.extend_from_slice(&make_dirty_with_log(&mut scratch, 100, &bins)[ENTRY..]);
        assert!(replay(hive.clone(), &[&stale]).is_err());
        assert_eq!(replay(hive.clone(), &[&stale, &first]).unwrap().1, 1);
        let mut corrupt = first;
        corrupt[PAGE + 10] ^= 1;
        assert!(replay(hive, &[&corrupt]).is_err());
    }

    #[test]
    fn rejects_wrong_hives_checksums_hashes_ranges_and_incomplete_chains() {
        let (hive, log) = fixture();
        assert!(replay(hive.clone(), &[&log]).is_ok());
        for offset in [
            BASE_CHECKSUM,
            ENTRY + ENTRY_PAGES_HASH,
            ENTRY + ENTRY_HEADER_HASH,
            PAGE,
        ] {
            let mut bad = log.clone();
            bad[offset] ^= 1;
            assert!(replay(hive.clone(), &[&bad]).is_err(), "byte {offset}");
        }
        let mut other_file = log.clone();
        other_file[BASE_FILE_NAME] ^= 1;
        let checksum = base_block_checksum(&other_file);
        write_u32(&mut other_file, BASE_CHECKSUM, checksum);
        assert!(replay(hive.clone(), &[&other_file]).is_err());
        for (offset, value) in [
            (ENTRY + ENTRY_BINS_LEN, u32::MAX),
            (ENTRY + ENTRY_PAGE_COUNT, u32::MAX),
            (ENTRY + ENTRY_PAGE_REFS, BIN_ALIGNMENT as u32),
            (ENTRY + ENTRY_PAGE_REFS + 4, u32::MAX),
        ] {
            let mut bad = log.clone();
            write_u32(&mut bad, offset, value);
            rehash_first_entry(&mut bad);
            assert!(replay(hive.clone(), &[&bad]).is_err(), "field {offset}");
        }
        for length in [0, 511, 512, 1024, log.len() - 1] {
            assert!(
                replay(hive.clone(), &[&log[..length]]).is_err(),
                "length {length}"
            );
        }
        let mut other = hive.clone();
        let later = make_dirty_with_log(&mut other, 4, &hive[BASE_BLOCK_LEN..]);
        assert!(replay(hive.clone(), &[&log, &later]).is_err());
        let later = make_dirty_with_log(&mut other, 3, &hive[BASE_BLOCK_LEN..]);
        assert_eq!(replay(hive.clone(), &[&log, &later]).unwrap().1, 2);
        let mut conflicting = log.clone();
        conflicting[PAGE + 10] ^= 1;
        rehash_first_entry(&mut conflicting);
        assert!(replay(hive.clone(), &[&log, &conflicting]).is_err());
        assert!(replay(hive, &[]).is_err());
    }

    #[test]
    fn marvin32_matches_published_test_vectors() {
        let seed = 0x004F_B61A_001B_DBCC;
        assert_eq!(marvin32_seeded(seed, &[]), 0x30ED_35C1_00CD_3C7D);
        assert_eq!(marvin32_seeded(seed, &[0xAF]), 0x48E7_3FC7_7D75_DDC1);
    }
}
