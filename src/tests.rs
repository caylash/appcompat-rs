use crate::hive::{self, *};
use crate::{Error, FILETIME_UNIX_EPOCH, filetime_to_utc, u32_at, write_u32};

// 2024-01-02T03:04:05.5Z
pub const FIXTURE_FILETIME: u64 = 133_486_382_455_000_000;

#[derive(Debug, Clone, Copy)]
pub enum List {
    Li,
    Lf,
    Lh,
    Ri,
}

#[derive(Debug, Clone)]
pub struct Key {
    name: String,
    last_written: u64,
    values: Vec<(String, u32, Vec<u8>)>,
    children: Vec<Key>,
    list: List,
}

impl Key {
    pub fn new(name: &str) -> Self {
        Key {
            name: name.into(),
            last_written: FIXTURE_FILETIME,
            values: Vec::new(),
            children: Vec::new(),
            list: List::Lf,
        }
    }

    pub fn child(mut self, key: Key) -> Self {
        self.children.push(key);
        self
    }

    pub fn list(mut self, list: List) -> Self {
        self.list = list;
        self
    }

    pub fn last_written(mut self, filetime: u64) -> Self {
        self.last_written = filetime;
        self
    }

    pub fn value(mut self, name: &str, data_type: u32, data: &[u8]) -> Self {
        self.values.push((name.into(), data_type, data.to_vec()));
        self
    }

    pub fn string(self, name: &str, text: &str) -> Self {
        let mut data = utf16(text);
        data.extend_from_slice(&[0, 0]);
        self.value(name, REG_SZ, &data)
    }

    pub fn dword(self, name: &str, value: u32) -> Self {
        self.value(name, REG_DWORD, &value.to_le_bytes())
    }

    pub fn qword(self, name: &str, value: u64) -> Self {
        self.value(name, REG_QWORD, &value.to_le_bytes())
    }

    pub fn binary(self, name: &str, data: &[u8]) -> Self {
        self.value(name, REG_BINARY, data)
    }
}

pub fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

pub fn build(root: &Key) -> Vec<u8> {
    let mut writer = Writer {
        bin: vec![0; HBIN_HEADER_LEN],
    };
    let root_offset = writer.key(root, 0, true);
    let used = writer.bin.len();
    let total = used.next_multiple_of(BIN_ALIGNMENT);
    if total > used {
        let free_cell = (total - used) as i32;
        writer.bin.extend_from_slice(&free_cell.to_le_bytes());
        writer.bin.resize(total, 0);
    }
    writer.bin[..4].copy_from_slice(b"hbin");
    write_u32(&mut writer.bin, HBIN_SIZE, total as u32);

    let mut hive = vec![0u8; BASE_BLOCK_LEN];
    hive[..4].copy_from_slice(b"regf");
    for (at, value) in [
        (BASE_PRIMARY_SEQUENCE, 1),
        (BASE_SECONDARY_SEQUENCE, 1),
        (BASE_MAJOR_VERSION, 1),
        (BASE_MINOR_VERSION, 5),
        (BASE_FILE_TYPE, PRIMARY_FILE),
        (BASE_FILE_FORMAT, 1),
        (BASE_ROOT_CELL, root_offset),
        (BASE_BINS_LEN, total as u32),
        (BASE_CLUSTERING_FACTOR, 1),
    ] {
        write_u32(&mut hive, at, value);
    }
    hive[BASE_TIMESTAMP..BASE_TIMESTAMP + 8].copy_from_slice(&FIXTURE_FILETIME.to_le_bytes());
    let name = utf16("fixture.hve");
    hive[BASE_FILE_NAME..BASE_FILE_NAME + name.len()].copy_from_slice(&name);
    let checksum = base_block_checksum(&hive);
    write_u32(&mut hive, BASE_CHECKSUM, checksum);
    hive.extend(writer.bin);
    hive
}

struct Writer {
    bin: Vec<u8>,
}

impl Writer {
    fn alloc(&mut self, record: &[u8]) -> u32 {
        let offset = self.bin.len() as u32;
        let size = (4 + record.len()).next_multiple_of(CELL_ALIGNMENT);
        self.bin.extend_from_slice(&(-(size as i32)).to_le_bytes());
        self.bin.extend_from_slice(record);
        self.bin.resize(offset as usize + size, 0);
        offset
    }

    fn patch(&mut self, cell: u32, field: usize, value: u32) {
        write_u32(&mut self.bin, cell as usize + 4 + field, value);
    }

    fn key(&mut self, key: &Key, parent: u32, root: bool) -> u32 {
        let (name, compressed) = encode_name(&key.name);
        let mut nk = vec![0u8; NK_NAME + name.len()];
        nk[..2].copy_from_slice(b"nk");
        let mut flags = if compressed { NK_COMPRESSED_NAME } else { 0 };
        if root {
            flags |= NK_ROOT;
        }
        nk[NK_FLAGS..NK_FLAGS + 2].copy_from_slice(&flags.to_le_bytes());
        nk[NK_LAST_WRITTEN..NK_LAST_WRITTEN + 8].copy_from_slice(&key.last_written.to_le_bytes());
        write_u32(&mut nk, NK_PARENT, parent);
        nk[NK_NAME_LEN..NK_NAME_LEN + 2].copy_from_slice(&(name.len() as u16).to_le_bytes());
        nk[NK_NAME..].copy_from_slice(&name);
        let offset = self.alloc(&nk);

        if !key.children.is_empty() {
            let children: Vec<(u32, &str)> = key
                .children
                .iter()
                .map(|child| (self.key(child, offset, false), child.name.as_str()))
                .collect();
            let list = self.subkey_list(key.list, &children);
            self.patch(offset, NK_SUBKEY_COUNT, children.len() as u32);
            self.patch(offset, NK_SUBKEY_LIST, list);
        }
        if !key.values.is_empty() {
            let values: Vec<u32> = key.values.iter().map(|value| self.value(value)).collect();
            let list = self.offset_list(&values);
            self.patch(offset, NK_VALUE_COUNT, values.len() as u32);
            self.patch(offset, NK_VALUE_LIST, list);
        }
        offset
    }

    fn offset_list(&mut self, offsets: &[u32]) -> u32 {
        let bytes: Vec<u8> = offsets
            .iter()
            .flat_map(|offset| offset.to_le_bytes())
            .collect();
        self.alloc(&bytes)
    }

    fn subkey_list(&mut self, kind: List, children: &[(u32, &str)]) -> u32 {
        let signature: &[u8; 2] = match kind {
            List::Li => b"li",
            List::Lf => b"lf",
            List::Lh => b"lh",
            List::Ri => return self.subkey_index(children),
        };
        let mut list = signature.to_vec();
        list.extend_from_slice(&(children.len() as u16).to_le_bytes());
        for (offset, name) in children {
            list.extend_from_slice(&offset.to_le_bytes());
            match kind {
                List::Lf => list.extend_from_slice(&name_hint(name)),
                List::Lh => list.extend_from_slice(&name_hash(name).to_le_bytes()),
                _ => {}
            }
        }
        self.alloc(&list)
    }

    fn subkey_index(&mut self, children: &[(u32, &str)]) -> u32 {
        let lists: Vec<u32> = children
            .chunks(2)
            .map(|part| self.subkey_list(List::Li, part))
            .collect();
        let mut index = b"ri".to_vec();
        index.extend_from_slice(&(lists.len() as u16).to_le_bytes());
        index.extend(lists.iter().flat_map(|list| list.to_le_bytes()));
        self.alloc(&index)
    }

    fn value(&mut self, (name, data_type, data): &(String, u32, Vec<u8>)) -> u32 {
        let (name_bytes, compressed) = encode_name(name);
        let mut vk = vec![0u8; VK_NAME + name_bytes.len()];
        vk[..2].copy_from_slice(b"vk");
        vk[VK_NAME_LEN..VK_NAME_LEN + 2].copy_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        let mut stored_len = data.len() as u32;
        if data.len() <= VK_INLINE_DATA_MAX {
            stored_len |= VK_DATA_INLINE;
            vk[VK_DATA..VK_DATA + data.len()].copy_from_slice(data);
        } else {
            let cell = if data.len() > BIG_DATA_SEGMENT_LEN {
                self.big_data(data)
            } else {
                self.alloc(data)
            };
            write_u32(&mut vk, VK_DATA, cell);
        }
        write_u32(&mut vk, VK_DATA_LEN, stored_len);
        write_u32(&mut vk, VK_TYPE, *data_type);
        let flags = if compressed { VK_COMPRESSED_NAME } else { 0 };
        vk[VK_FLAGS..VK_FLAGS + 2].copy_from_slice(&flags.to_le_bytes());
        vk[VK_NAME..].copy_from_slice(&name_bytes);
        self.alloc(&vk)
    }

    fn big_data(&mut self, data: &[u8]) -> u32 {
        let segments: Vec<u32> = data
            .chunks(BIG_DATA_SEGMENT_LEN)
            .map(|segment| self.alloc(segment))
            .collect();
        let list = self.offset_list(&segments);
        let mut db = b"db".to_vec();
        db.extend_from_slice(&(segments.len() as u16).to_le_bytes());
        db.extend_from_slice(&list.to_le_bytes());
        self.alloc(&db)
    }
}

fn name_hint(name: &str) -> [u8; 4] {
    let mut hint = [0u8; 4];
    for (slot, ch) in hint.iter_mut().zip(name.chars()) {
        *slot = ch as u8;
    }
    hint
}

fn name_hash(name: &str) -> u32 {
    name.to_uppercase()
        .chars()
        .fold(0, |hash, ch| hash.wrapping_mul(37).wrapping_add(ch as u32))
}

fn encode_name(name: &str) -> (Vec<u8>, bool) {
    if name.chars().all(|ch| (ch as u32) < 0x100) {
        (name.chars().map(|ch| ch as u8).collect(), true)
    } else {
        (utf16(name), false)
    }
}

/// xorshift64*, seeded so every failure reproduces.
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    pub fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }
}

pub fn shim_entry(path: &str, filetime: u64, data: &[u8]) -> Vec<u8> {
    let path = utf16(path);
    let body_len = 2 + path.len() + 8 + 4 + data.len();
    let checksum = 0u32;
    let mut entry = b"10ts".to_vec();
    entry.extend_from_slice(&checksum.to_le_bytes());
    entry.extend_from_slice(&(body_len as u32).to_le_bytes());
    entry.extend_from_slice(&(path.len() as u16).to_le_bytes());
    entry.extend_from_slice(&path);
    entry.extend_from_slice(&filetime.to_le_bytes());
    entry.extend_from_slice(&(data.len() as u32).to_le_bytes());
    entry.extend_from_slice(data);
    entry
}

pub fn shim_value(header_len: u32, entries: &[Vec<u8>]) -> Vec<u8> {
    let mut value = vec![0; header_len as usize];
    write_u32(&mut value, 0, header_len);
    value.extend(entries.concat());
    value
}

pub fn system_hive(cache: &[u8]) -> Key {
    Key::new("SYSTEM-FIXTURE")
        .child(Key::new("Select").dword("Current", 1))
        .child(
            Key::new("ControlSet001").child(
                Key::new("Control").child(
                    Key::new("Session Manager")
                        .child(Key::new("AppCompatCache").binary("AppCompatCache", cache)),
                ),
            ),
        )
}

pub(crate) const HASH: &str = "abcdef0123456789abcdef0123456789abcdef01";

pub(crate) fn amcache_key() -> Key {
    Key::new("{fixture-root}").child(
        Key::new("Root")
            .child(
                Key::new("InventoryApplicationFile")
                    .child(
                        Key::new("agent.exe|1a2b3c4d")
                            .string("LowerCaseLongPath", r"c:\tools\agent.exe")
                            .string("FileId", &format!("0000{}", HASH.to_uppercase()))
                            .qword("Size", 123_456)
                            .string("Name", "agent.exe")
                            .string("Publisher", "Example Corp")
                            .string("Version", "1.2.3")
                            .string("LinkDate", "01/02/2024 03:04:05")
                            .string("BinaryType", "pe64_amd64")
                            .string("ProgramId", "0006fixtureprogram")
                            .dword("IsOsComponent", 0)
                            .qword("Usn", 99),
                    )
                    .child(
                        Key::new("sparse.exe|ffff")
                            .string("FileId", &format!("0000{}", "x".repeat(40)))
                            .dword("Size", 5) // Size should be a QWORD
                            .string("Name", ""),
                    ),
            )
            .child(
                Key::new("InventoryApplication").child(
                    Key::new("0006FixtureProgram")
                        .string("Name", "Agent Tool")
                        .string("Publisher", "Example Corp")
                        .string("InstallDate", "01/02/2024 00:00:00")
                        .string("RootDirPath", r"C:\Tools"),
                ),
            ),
    )
}

const PACKAGED_APP: &str =
    "0000000b\t00010002000300ff\t000A00004E200001\t8664\tExample.Agent\tabcde12345xyz\t";

#[test]
fn decodes_packaged_apps_without_joining_them_as_paths() {
    use crate::{correlate, shimcache};

    let cache = shim_value(
        0x34,
        &[
            shim_entry(PACKAGED_APP, 0, &[]),
            shim_entry(&format!("{PACKAGED_APP}neutral"), 0, &[]),
            shim_entry(r"C:\Tools\agent.exe", FIXTURE_FILETIME, &[]),
        ],
    );
    let shim = shimcache::parse(&cache).unwrap();
    let result = correlate::correlate(&shim, &[]);
    assert_eq!(result.unmatched_shimcache, [&shim[0], &shim[1]]);
    assert_eq!(shim[0].path, PACKAGED_APP);
    let app = shim[0].packaged_app().unwrap();
    assert_eq!(app.unknown, 11);
    assert_eq!(app.version, "1.2.3.255");
    assert_eq!(app.max_version_tested, "10.0.20000.1");
    assert_eq!(app.architecture, 0x8664);
    assert_eq!(app.name, "Example.Agent");
    assert_eq!(app.publisher_id, "abcde12345xyz");
    assert_eq!(app.resource_id, "");
    assert_eq!(shim[1].packaged_app().unwrap().resource_id, "neutral");
    assert_eq!(shim[2].packaged_app(), None);
}

#[test]
fn malformed_packaged_apps_keep_the_raw_record() {
    use crate::shimcache;

    for raw in [
        PACKAGED_APP.trim_end().to_owned(),
        format!("{PACKAGED_APP}\textra"),
        PACKAGED_APP.replace("0000000b", "+000000b"),
        PACKAGED_APP.replace("00ff", "00fg"),
        PACKAGED_APP.replace("4E20", "4E2"),
        PACKAGED_APP.replace("8664", "18664"),
        PACKAGED_APP.replace("Example.Agent", ""),
        PACKAGED_APP.replace("abcde12345xyz", ""),
    ] {
        let cache = shim_value(0x34, &[shim_entry(&raw, 0, &[])]);
        let shim = shimcache::parse(&cache).unwrap();
        assert_eq!(shim[0].path, raw);
        assert_eq!(shim[0].packaged_app(), None, "{raw:?}");
    }
}

#[cfg(feature = "serde")]
#[test]
fn serializes_correlation_from_synthetic_hives() {
    use crate::{amcache, correlate, shimcache};

    let cache = shim_value(
        0x34,
        &[
            shim_entry(r"\??\C:\Tools\Agent.exe", FIXTURE_FILETIME, &[]),
            shim_entry(PACKAGED_APP, 0, &[]),
        ],
    );
    let system = Hive::new(build(&system_hive(&cache)), &[]).unwrap();
    let inventory = Hive::new(build(&amcache_key()), &[]).unwrap();
    let shim = shimcache::from_system_hive(&system).unwrap();
    let inventory = amcache::parse(&inventory).unwrap();
    let result = correlate::correlate(&shim, &inventory.files);

    let json = serde_json::to_value(&result).unwrap();
    let program = &json["programs"][0];
    assert_eq!(program["path"], r"c:\tools\agent.exe");
    assert_eq!(program["presence"], "Both");
    assert_eq!(program["amcache"][0]["sha1"], HASH);
    assert_eq!(json["unmatched_shimcache"][0]["path"], PACKAGED_APP);
    let app = result.unmatched_shimcache[0].packaged_app().unwrap();
    let json = serde_json::to_value(app).unwrap();
    assert_eq!(json["name"], "Example.Agent");
    assert_eq!(json["version"], "1.2.3.255");
}

#[cfg(feature = "serde")]
#[test]
fn writes_flat_csv_rows_in_path_order() {
    use crate::{amcache::AmcacheFile, correlate::correlate, shimcache};

    let cache = shim_value(
        0x34,
        &[
            shim_entry(r"C:\Tools\Shim.exe", 0, &[]),
            shim_entry(r"C:\Tools\Both.exe", 0, &[]),
            shim_entry(r"\??\C:\Tools\BOTH.exe", 0, &[]),
            shim_entry(PACKAGED_APP, 0, &[]),
        ],
    );
    let shim = shimcache::parse(&cache).unwrap();
    let files = [
        AmcacheFile {
            path: Some(r"C:\Tools\Both.exe".into()),
            sha1: Some(HASH.into()),
            size: Some(123),
            ..Default::default()
        },
        AmcacheFile {
            path: Some(r"c:\tools\both.exe".into()),
            size: Some(0),
            ..Default::default()
        },
        AmcacheFile {
            path: Some(r"C:\Tools\App,One.exe".into()),
            ..Default::default()
        },
        AmcacheFile::default(),
    ];
    let result = correlate(&shim, &files);
    let mut writer = csv::Writer::from_writer(Vec::new());
    for row in result.csv_rows() {
        writer.serialize(row).unwrap();
    }
    let csv = String::from_utf8(writer.into_inner().unwrap()).unwrap();
    assert_eq!(
        csv,
        format!(
            "path,presence,sha1,size\n\
             \"c:\\tools\\app,one.exe\",AmcacheOnly,,\n\
             c:\\tools\\both.exe,Both,{HASH},123\n\
             c:\\tools\\both.exe,Both,,0\n\
             c:\\tools\\shim.exe,ShimCacheOnly,,\n"
        )
    );
}

#[test]
fn filetime_conversion_matches_known_points() {
    assert_eq!(filetime_to_utc(0), None);
    assert_eq!(
        filetime_to_utc(FILETIME_UNIX_EPOCH).unwrap().to_rfc3339(),
        "1970-01-01T00:00:00+00:00"
    );
    assert_eq!(
        filetime_to_utc(1).unwrap().to_rfc3339(),
        "1601-01-01T00:00:00.000000100+00:00"
    );
    assert_eq!(
        filetime_to_utc(FIXTURE_FILETIME).unwrap().to_rfc3339(),
        "2024-01-02T03:04:05.500+00:00"
    );
    assert_eq!(filetime_to_utc(u64::MAX), None);
}

// The writer puts the root key first.
const ROOT_CELL: usize = BASE_BLOCK_LEN + HBIN_HEADER_LEN;
const ROOT_RECORD: usize = ROOT_CELL + 4;

fn large() -> Vec<u8> {
    (0..40_000u32).map(|i| (i % 251) as u8).collect()
}

fn sample() -> Key {
    sample_with(&large())
}

fn sample_with(blob: &[u8]) -> Key {
    Key::new("ROOT")
        .child(
            Key::new("Lf")
                .list(List::Lf)
                .child(Key::new("a"))
                .child(Key::new("b")),
        )
        .child(
            Key::new("Li")
                .list(List::Li)
                .child(Key::new("a"))
                .child(Key::new("b"))
                .child(Key::new("c")),
        )
        .child(Key::new("Lh").list(List::Lh).child(Key::new("only")))
        .child(
            Key::new("Ri")
                .list(List::Ri)
                .child(Key::new("1"))
                .child(Key::new("2"))
                .child(Key::new("3")),
        )
        .child(
            Key::new("Values")
                .string("Text", "hello")
                .string("", "default")
                .dword("Small", 7)
                .qword("Big", u64::MAX)
                .binary("Empty", &[])
                .binary("Large", blob)
                .string(r"C:\value\names\may\contain\backslashes", "ok"),
        )
        .child(Key::new("Ünïcode ключ").last_written(0))
}

fn read_u32(bytes: &[u8], at: usize) -> u32 {
    u32_at(bytes, at).unwrap()
}

/// File offset of the record in the cell at hive-bin-relative `offset`.
fn record_at(offset: u32) -> usize {
    BASE_BLOCK_LEN + offset as usize + 4
}

fn subkey_record(bytes: &[u8], name: &str) -> usize {
    let hive = Hive::new(bytes.to_vec(), &[]).unwrap();
    record_at(hive.open_key(name).unwrap().unwrap().offset)
}

fn reseal(bytes: &mut [u8]) {
    let checksum = base_block_checksum(bytes);
    write_u32(bytes, BASE_CHECKSUM, checksum);
}

fn names(keys: Vec<hive::Key<'_>>) -> Vec<String> {
    keys.iter().map(|key| key.name().to_owned()).collect()
}

fn walk(hive: &Hive) -> Result<usize, Error> {
    let mut stack = vec![hive.root()?];
    let mut keys = 0;
    while let Some(key) = stack.pop() {
        keys += 1;
        for value in key.values()? {
            let _ = (value.string(), value.dword(), value.qword());
        }
        stack.extend(key.subkeys()?);
    }
    Ok(keys)
}

#[test]
fn reads_keys_values_and_every_list_kind() {
    let hive = Hive::new(build(&sample()), &[]).unwrap();
    let root = hive.root().unwrap();
    assert_eq!(root.name(), "ROOT");
    assert_eq!(root.last_written_filetime(), FIXTURE_FILETIME);
    assert_eq!(
        root.last_written().unwrap().to_rfc3339(),
        "2024-01-02T03:04:05.500+00:00"
    );
    assert_eq!(hive.replayed_log_entries(), 0);
    assert_eq!(walk(&hive).unwrap(), 16);

    for (list, expected) in [
        ("Lf", &["a", "b"][..]),
        ("Li", &["a", "b", "c"]),
        ("Lh", &["only"]),
        ("Ri", &["1", "2", "3"]),
    ] {
        let key = hive.open_key(list).unwrap().unwrap();
        assert_eq!(names(key.subkeys().unwrap()), expected, "{list}");
    }
    assert_eq!(hive.open_key(r"lf\B").unwrap().unwrap().name(), "b");
    assert!(hive.open_key(r"Lf\missing").unwrap().is_none());
    let unicode = hive.open_key("ÜNÏCODE КЛЮЧ").unwrap().unwrap();
    assert_eq!(unicode.name(), "Ünïcode ключ");
    assert_eq!(unicode.last_written(), None);

    let values = hive.open_key("Values").unwrap().unwrap();
    let get = |name: &str| values.value(name).unwrap().unwrap();
    assert_eq!(get("text").string().as_deref(), Some("hello"));
    assert_eq!(get("").string().as_deref(), Some("default"));
    assert_eq!(get("Small").dword(), Some(7));
    assert_eq!(get("Small").string(), None, "type is checked");
    assert_eq!(get("Big").qword(), Some(u64::MAX));
    assert_eq!(get("Big").dword(), None);
    assert_eq!(get("Empty").data, Vec::<u8>::new());
    assert_eq!(
        get("Large").data,
        large(),
        "big data spans three db segments"
    );
    assert_eq!(
        get(r"C:\value\names\may\contain\backslashes")
            .string()
            .as_deref(),
        Some("ok")
    );
    assert!(values.value("missing").unwrap().is_none());
    assert_eq!(values.values().unwrap().len(), 7);
}

#[test]
fn rejects_bad_cell_sizes_and_unreplayed_dirty_hives() {
    let clean = build(&sample());
    for size in [0, 4, 9, i32::MIN, 1 << 30] {
        let mut bytes = clean.clone();
        bytes[ROOT_CELL..ROOT_CELL + 4].copy_from_slice(&size.to_le_bytes());
        assert!(
            matches!(
                Hive::new(bytes, &[]),
                Err(Error::Malformed {
                    offset: ROOT_CELL,
                    ..
                })
            ),
            "{size}"
        );
    }
    let mut dirty = clean.clone();
    write_u32(&mut dirty, BASE_PRIMARY_SEQUENCE, 2);
    reseal(&mut dirty);
    assert_eq!(Hive::new(dirty.clone(), &[]).unwrap_err(), Error::DirtyHive);
    assert_eq!(walk(&Hive::new_ignoring_logs(dirty).unwrap()).unwrap(), 16);
}

#[test]
fn rejects_bad_base_blocks_and_bins() {
    let clean = build(&sample());
    let mut bytes = clean.clone();
    bytes[100] ^= 1;
    assert!(matches!(
        Hive::new(bytes, &[]),
        Err(Error::Malformed {
            offset: BASE_CHECKSUM,
            ..
        })
    ));
    let mut bytes = clean.clone();
    write_u32(&mut bytes, BASE_MINOR_VERSION, 2);
    reseal(&mut bytes);
    assert!(matches!(
        Hive::new(bytes, &[]),
        Err(Error::UnsupportedFormat(_))
    ));
    let mut bytes = clean.clone();
    write_u32(&mut bytes, BASE_BINS_LEN, 1 << 30);
    reseal(&mut bytes);
    assert!(Hive::new(bytes, &[]).is_err(), "bins size past end of file");
    let mut bytes = clean.clone();
    bytes[BASE_BLOCK_LEN] = b'x';
    assert!(Hive::new(bytes, &[]).is_err(), "hbin signature");
    let mut bytes = clean.clone();
    write_u32(&mut bytes, BASE_BLOCK_LEN + HBIN_OFFSET, 4096);
    assert!(Hive::new(bytes, &[]).is_err(), "hbin offset");
    assert!(Hive::new(clean[..4000].to_vec(), &[]).is_err());
    assert!(Hive::new(Vec::new(), &[]).is_err());
}

#[test]
fn offsets_must_land_on_allocated_cell_starts() {
    let clean = build(&sample());
    let root_list = read_u32(&clean, ROOT_RECORD + NK_SUBKEY_LIST);

    let mut bytes = clean.clone();
    write_u32(&mut bytes, ROOT_RECORD + NK_SUBKEY_LIST, root_list + 8);
    let hive = Hive::new(bytes, &[]).unwrap();
    assert!(
        matches!(hive.root().unwrap().subkeys(), Err(Error::Malformed { reason, .. }) if reason.contains("start of a cell"))
    );

    let mut bytes = clean.clone();
    let at = BASE_BLOCK_LEN + root_list as usize;
    let size = i32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
    bytes[at..at + 4].copy_from_slice(&size.abs().to_le_bytes());
    let hive = Hive::new(bytes, &[]).unwrap();
    assert!(
        matches!(hive.root().unwrap().subkeys(), Err(Error::Malformed { reason, .. }) if reason.contains("free"))
    );

    let mut bytes = clean.clone();
    write_u32(&mut bytes, BASE_ROOT_CELL, root_list);
    reseal(&mut bytes);
    assert!(
        Hive::new(bytes, &[]).unwrap().root().is_err(),
        "root offset at a list cell"
    );
}

#[test]
fn key_tree_cannot_loop_or_repeat() {
    let clean = build(&sample());

    let mut bytes = clean.clone();
    let lh = subkey_record(&clean, "Lh");
    write_u32(&mut bytes, lh + NK_PARENT, 0);
    let hive = Hive::new(bytes, &[]).unwrap();
    assert!(
        matches!(hive.root().unwrap().subkeys(), Err(Error::Malformed { reason, .. }) if reason.contains("parent"))
    );

    let mut bytes = clean.clone();
    let list = record_at(read_u32(&clean, lh + NK_SUBKEY_LIST));
    write_u32(&mut bytes, list + 4, read_u32(&clean, BASE_ROOT_CELL));
    let hive = Hive::new(bytes, &[]).unwrap();
    assert!(
        hive.open_key("Lh").unwrap().unwrap().subkeys().is_err(),
        "root listed as a subkey"
    );

    let mut bytes = clean.clone();
    let li = subkey_record(&clean, "Li");
    let list = record_at(read_u32(&clean, li + NK_SUBKEY_LIST));
    let first = read_u32(&clean, list + 4);
    write_u32(&mut bytes, list + 8, first);
    let hive = Hive::new(bytes, &[]).unwrap();
    assert!(
        matches!(hive.open_key("Li").unwrap().unwrap().subkeys(), Err(Error::Malformed { reason, .. }) if reason.contains("twice"))
    );

    let mut bytes = clean.clone();
    let ri = subkey_record(&clean, "Ri");
    let index = read_u32(&clean, ri + NK_SUBKEY_LIST);
    write_u32(&mut bytes, record_at(index) + 4, index);
    let hive = Hive::new(bytes, &[]).unwrap();
    assert!(
        hive.open_key("Ri").unwrap().unwrap().subkeys().is_err(),
        "ri index pointing at itself"
    );

    let mut bytes = clean.clone();
    write_u32(&mut bytes, li + NK_SUBKEY_COUNT, 2);
    let hive = Hive::new(bytes, &[]).unwrap();
    assert!(hive.open_key("Li").unwrap().unwrap().subkeys().is_err());
}

#[test]
fn value_data_bounds_are_checked() {
    let clean = build(&sample());
    let values_key = subkey_record(&clean, "Values");
    let list = record_at(read_u32(&clean, values_key + NK_VALUE_LIST));
    let value_record = |index: usize| record_at(read_u32(&clean, list + index * 4));
    let small = value_record(2);
    let large = value_record(5);

    let mut bytes = clean.clone();
    write_u32(&mut bytes, small + VK_DATA_LEN, VK_DATA_INLINE | 5);
    let hive = Hive::new(bytes, &[]).unwrap();
    assert!(hive.open_key("Values").unwrap().unwrap().values().is_err());

    let mut bytes = clean.clone();
    write_u32(&mut bytes, large + VK_DATA_LEN, 50_000);
    let hive = Hive::new(bytes, &[]).unwrap();
    assert!(matches!(
        hive.open_key("Values").unwrap().unwrap().value("Large"),
        Err(Error::Malformed { reason, .. }) if reason.contains("big-data")
    ));

    let mut bytes = clean.clone();
    write_u32(&mut bytes, values_key + NK_VALUE_COUNT, u32::MAX);
    let hive = Hive::new(bytes, &[]).unwrap();
    assert!(hive.open_key("Values").unwrap().unwrap().values().is_err());
}

#[test]
fn dirty_hive_replays_its_log() {
    let old = build(&Key::new("ROOT").child(Key::new("Old")));
    let new = build(
        &Key::new("ROOT")
            .child(Key::new("Old"))
            .child(Key::new("New").string("Only", "in the log")),
    );
    let mut primary = old.clone();
    let log = make_dirty_with_log(&mut primary, 2, &new[BASE_BLOCK_LEN..]);

    assert_eq!(
        Hive::new(primary.clone(), &[]).unwrap_err(),
        Error::DirtyHive
    );
    let stale = Hive::new_ignoring_logs(primary.clone()).unwrap();
    assert!(
        stale.open_key("New").unwrap().is_none(),
        "primary alone lacks the newest key"
    );

    let hive = Hive::new(primary, &[&log]).unwrap();
    assert_eq!(hive.replayed_log_entries(), 1);
    let key = hive.open_key("New").unwrap().unwrap();
    assert_eq!(
        key.value("Only").unwrap().unwrap().string().as_deref(),
        Some("in the log")
    );
}

#[test]
fn random_corruption_never_panics() {
    // Mostly the small tree, so corruption lands in records rather than blob bytes.
    let small = build(&sample_with(&[1, 2, 3, 4, 5, 6]));
    let full = build(&sample());
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    for round in 0..3000 {
        let mut bytes = if round % 5 == 0 {
            full.clone()
        } else {
            small.clone()
        };
        for _ in 0..1 + rng.below(8) {
            let at = rng.below(bytes.len());
            bytes[at] = rng.next() as u8;
        }
        if round % 10 == 0 {
            bytes.truncate(rng.below(bytes.len()));
        }
        // Usually reseal, so corruption gets past the base block checksum.
        if round % 4 != 0 && bytes.len() >= BASE_CHECKSUM + 4 {
            reseal(&mut bytes);
        }
        let _ = Hive::new(bytes.clone(), &[]).and_then(|hive| walk(&hive));
        let _ = Hive::new_ignoring_logs(bytes).and_then(|hive| walk(&hive));
    }
}

#[test]
fn random_log_corruption_never_panics() {
    let old = build(&Key::new("ROOT").child(Key::new("Old")));
    let new = build(&sample());
    let mut primary = old.clone();
    let log = make_dirty_with_log(&mut primary, 2, &new[BASE_BLOCK_LEN..]);
    let mut rng = Rng(0x0123_4567_89AB_CDEF);
    for _ in 0..2000 {
        let mut bad = log.clone();
        for _ in 0..1 + rng.below(4) {
            let at = LOG_BASE_BLOCK_LEN + rng.below(64);
            bad[at] = rng.next() as u8;
        }
        rehash_first_entry(&mut bad);
        let _ = Hive::new(primary.clone(), &[&bad]).and_then(|hive| walk(&hive));
    }
    assert_eq!(walk(&Hive::new(primary, &[&log]).unwrap()).unwrap(), 16);
}

#[test]
fn utf16_names_round_trip() {
    let name = "日本語";
    let hive = Hive::new(
        build(&Key::new("R").child(Key::new(name).value(name, REG_BINARY, &[1]))),
        &[],
    )
    .unwrap();
    let key = hive.open_key(name).unwrap().unwrap();
    assert_eq!(key.values().unwrap()[0].name, name);
    assert_eq!(utf16(name).len(), 6);
}

#[test]
fn open_reads_the_logs_next_to_the_hive() {
    let dir = std::env::temp_dir().join(format!("appcompat-open-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("Amcache.hve");
    let old = build(&Key::new("ROOT").child(Key::new("Old")));
    let new = build(
        &Key::new("ROOT")
            .child(Key::new("Old"))
            .child(Key::new("New")),
    );
    let mut primary = old.clone();
    let log = make_dirty_with_log(&mut primary, 2, &new[BASE_BLOCK_LEN..]);
    std::fs::write(&path, &primary).unwrap();
    assert_eq!(Hive::open(&path).unwrap_err(), Error::DirtyHive);

    std::fs::write(dir.join("Amcache.hve.LOG1"), &log).unwrap();
    let hive = Hive::open(&path).unwrap();
    assert!(hive.open_key("New").unwrap().is_some());
    assert_eq!(
        Hive::open(dir.join("missing.hve")).unwrap_err(),
        Error::Io(std::io::ErrorKind::NotFound)
    );
    std::fs::remove_dir_all(&dir).unwrap();
}
