//! Raw SMBIOS table via GetSystemFirmwareTable('RSMB'): BIOS, system UUID,
//! motherboard, chassis, CPU socket data and memory modules.
//! Field offsets follow the DMTF SMBIOS reference specification (DSP0134).

use windows::Win32::System::SystemInformation::{FIRMWARE_TABLE_PROVIDER, GetSystemFirmwareTable};

use crate::report::{Item, Section};
use crate::util::{u16_at, u32_at};

pub struct Structure {
    kind: u8,
    data: Vec<u8>,
    strings: Vec<String>,
}

impl Structure {
    fn str(&self, off: usize) -> String {
        match self.data.get(off) {
            Some(&i) if i > 0 => self.strings.get(i as usize - 1).map(|s| s.trim().to_string()).unwrap_or_default(),
            _ => String::new(),
        }
    }
}

pub struct Smbios {
    major: u8,
    minor: u8,
    structs: Vec<Structure>,
}

impl Smbios {
    fn of(&self, kind: u8) -> impl Iterator<Item = &Structure> {
        self.structs.iter().filter(move |s| s.kind == kind)
    }

    pub fn len(&self) -> usize {
        self.structs.len()
    }

    /// Whether `copy` is this table as Windows saves it: the system UUID,
    /// serials and asset tags are blanked there, so blanks count as equal.
    pub fn matches_copy(&self, copy: &Smbios) -> bool {
        let blank = |s: &str| s.chars().all(|c| c == ' ' || c == '0');
        let same = |a: &Structure, b: &Structure| {
            let uuid = 0x08..0x18;
            let uuid_blank = a.kind == 1 && b.data.get(uuid.clone()).is_some_and(|u| u.iter().all(|x| *x == 0));
            a.kind == b.kind
                && a.data.len() == b.data.len()
                && a.data.iter().zip(&b.data).enumerate().all(|(i, (x, y))| x == y || uuid_blank && uuid.contains(&i))
                && a.strings.len() == b.strings.len()
                && a.strings.iter().zip(&b.strings).all(|(x, y)| x == y || blank(y))
        };
        self.len() == copy.len() && self.structs.iter().zip(&copy.structs).all(|(a, b)| same(a, b))
    }

    /// String at `off` in the first structure of type `kind`.
    fn first(&self, kind: u8, off: usize) -> String {
        self.of(kind).next().map(|s| s.str(off)).unwrap_or_default()
    }

    pub fn uuid(&self) -> String {
        self.of(1).next().map(|s| format_uuid(self, s)).unwrap_or_default()
    }

    /// One entry per installed module (size 0 means an empty slot).
    pub fn memory_serials(&self) -> Vec<String> {
        self.of(17).filter(|m| u16_at(&m.data, 0x0C).is_some_and(|s| s != 0)).map(|m| m.str(0x18)).collect()
    }

    /// CPUID leaf 1 EAX of the first processor, as recorded by the firmware.
    pub fn cpu_signature(&self) -> Option<u32> {
        u32_at(&self.of(4).next()?.data, 0x08).filter(|v| *v != 0)
    }

    /// (name, value, where Windows keeps it under `HARDWARE\...\BIOS`)
    pub fn names(&self) -> [(&'static str, String, &'static str); 5] {
        [
            ("System manufacturer", self.first(1, 0x04), "SystemManufacturer"),
            ("System product", self.first(1, 0x05), "SystemProductName"),
            ("Board manufacturer", self.first(2, 0x04), "BaseBoardManufacturer"),
            ("Board product", self.first(2, 0x05), "BaseBoardProduct"),
            ("BIOS version", self.first(0, 0x05), "BIOSVersion"),
        ]
    }
}

pub fn read() -> Option<Smbios> {
    let provider = FIRMWARE_TABLE_PROVIDER(u32::from_be_bytes(*b"RSMB"));
    let size = unsafe { GetSystemFirmwareTable(provider, 0, None) };
    if size == 0 {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    let got = unsafe { GetSystemFirmwareTable(provider, 0, Some(&mut buf)) };
    if got == 0 || got > size {
        return None;
    }
    parse(&buf)
}

/// The copy of the table that Windows saves in the registry, without serials.
pub fn read_registry_copy() -> Option<Smbios> {
    use windows::Win32::System::Registry::HKEY_LOCAL_MACHINE;
    const KEY: &str = r"SYSTEM\CurrentControlSet\Services\mssmbios\Data";
    parse(&crate::util::reg_binary(HKEY_LOCAL_MACHINE, KEY, "SMBiosData")?)
}

/// `buf` is a RawSMBIOSData: 8-byte header followed by the structure table.
fn parse(buf: &[u8]) -> Option<Smbios> {
    let (major, minor) = (*buf.get(1)?, *buf.get(2)?);
    let len = u32_at(buf, 4)? as usize;
    let table = buf.get(8..8 + len)?;

    let mut structs = Vec::new();
    let mut i = 0;
    while i + 4 <= table.len() {
        let (kind, formatted_len) = (table[i], table[i + 1] as usize);
        if formatted_len < 4 || i + formatted_len > table.len() {
            break;
        }
        // Unformatted section: null-terminated strings, ended by a double null.
        let start = i + formatted_len;
        let mut end = start;
        while end + 1 < table.len() && !(table[end] == 0 && table[end + 1] == 0) {
            end += 1;
        }
        let strings = table[start..end].split(|&b| b == 0).map(|s| String::from_utf8_lossy(s).into_owned()).collect();
        structs.push(Structure { kind, data: table[i..start].to_vec(), strings });
        i = end + 2;
        if kind == 127 {
            break;
        }
    }
    Some(Smbios { major, minor, structs })
}

#[cfg(test)]
#[test]
fn accepts_only_blanked_copies() {
    let table = |uuid: u8, version: &str, serial: &str| {
        let mut data = vec![1, 27, 0, 0];
        data.extend([0; 4]);
        data.extend([uuid; 16]);
        Smbios { major: 3, minor: 3, structs: vec![Structure { kind: 1, data, strings: vec![version.into(), serial.into()] }] }
    };
    let firmware = table(7, "V1", "ABC");
    assert!(firmware.matches_copy(&table(7, "V1", "ABC")));
    assert!(firmware.matches_copy(&table(0, "V1", "   ")));
    assert!(!firmware.matches_copy(&table(8, "V1", "   ")));
    assert!(!firmware.matches_copy(&table(0, "V1", "ABD")));
    assert!(!firmware.matches_copy(&table(0, "V2", "   ")));
}

fn section(
    sm: Option<&Smbios>,
    key: &'static str,
    title: &'static str,
    kind: u8,
    f: impl Fn(&Smbios, &Structure) -> Option<Item>,
) -> Section {
    let s = Section::new(key, title);
    match sm {
        Some(sm) => s.items(sm.of(kind).filter_map(|st| f(sm, st))),
        None => s.note("SMBIOS table unavailable"),
    }
}

pub fn bios(sm: Option<&Smbios>) -> Section {
    section(sm, "bios", "BIOS", 0, |_, b| {
        Some(Item::new().add("vendor", b.str(0x04)).add("version", b.str(0x05)).add("date", b.str(0x08)))
    })
}

pub fn uuid(sm: Option<&Smbios>) -> Section {
    section(sm, "smbios_uuid", "SMBIOS UUID", 1, |sm, s| Some(Item::new().add("uuid", format_uuid(sm, s))))
}

pub fn system(sm: Option<&Smbios>) -> Section {
    section(sm, "system", "SYSTEM", 1, |_, s| {
        Some(
            Item::new()
                .add("product", s.str(0x05))
                .add("manufacturer", s.str(0x04))
                .add("serial", s.str(0x07))
                .add("sku", s.str(0x19))
                .add("family", s.str(0x1A)),
        )
    })
}

pub fn baseboard(sm: Option<&Smbios>) -> Section {
    section(sm, "motherboard", "MOTHERBOARD", 2, |_, b| {
        Some(
            Item::new()
                .add("manufacturer", b.str(0x04))
                .add("product", b.str(0x05))
                .add("version", b.str(0x06))
                .add("serial", b.str(0x07))
                .add("asset_tag", b.str(0x08)),
        )
    })
}

pub fn chassis(sm: Option<&Smbios>) -> Section {
    section(sm, "chassis", "CHASSIS", 3, |_, c| {
        Some(
            Item::new()
                .add("manufacturer", c.str(0x04))
                .add("serial", c.str(0x07))
                .add("asset_tag", c.str(0x08)),
        )
    })
}

pub fn memory(sm: Option<&Smbios>) -> Section {
    section(sm, "ram", "RAM", 17, |_, m| {
        let size_mb = match u16_at(&m.data, 0x0C)? {
            0 => return None, // empty slot
            0xFFFF => None,
            0x7FFF => u32_at(&m.data, 0x1C).map(|v| (v & 0x7FFF_FFFF) as u64),
            v if v & 0x8000 != 0 => Some((v & 0x7FFF) as u64 / 1024),
            v => Some(v as u64),
        };
        let size = match size_mb {
            Some(mb) if mb >= 1024 && mb % 1024 == 0 => format!("{} GB", mb / 1024),
            Some(mb) => format!("{mb} MB"),
            None => String::new(),
        };
        let speed = u16_at(&m.data, 0x15).filter(|&s| s != 0 && s != 0xFFFF).map(|s| format!("{s} MT/s"));
        let slot = [m.str(0x11), m.str(0x10)].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join(" / ");
        Some(
            Item::new()
                .add("slot", slot)
                .add("manufacturer", m.str(0x17))
                .add("part", m.str(0x1A))
                .add("serial", m.str(0x18))
                .add("size", size)
                .add("speed", speed.unwrap_or_default()),
        )
    })
}

/// Serial number of the first processor structure (often an OEM placeholder).
pub fn cpu_serial(sm: Option<&Smbios>) -> String {
    sm.and_then(|sm| sm.of(4).next()).map(|p| p.str(0x20)).unwrap_or_default()
}

fn format_uuid(sm: &Smbios, s: &Structure) -> String {
    let Some(b) = s.data.get(0x08..0x18) else { return String::new() };
    if b.iter().all(|&x| x == 0) {
        return "not present".into();
    }
    if b.iter().all(|&x| x == 0xFF) {
        return "not set".into();
    }
    // Since SMBIOS 2.6 the first three fields are little-endian.
    let le = (sm.major, sm.minor) >= (2, 6);
    let (d1, d2, d3) = if le {
        (
            u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            u16::from_le_bytes([b[4], b[5]]),
            u16::from_le_bytes([b[6], b[7]]),
        )
    } else {
        (
            u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
            u16::from_be_bytes([b[4], b[5]]),
            u16::from_be_bytes([b[6], b[7]]),
        )
    };
    format!("{d1:08X}-{d2:04X}-{d3:04X}-{:02X}{:02X}-{}", b[8], b[9], crate::util::hex(&b[10..16]))
}
