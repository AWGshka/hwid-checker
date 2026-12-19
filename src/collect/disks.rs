//! Physical disks: model/serial via IOCTL_STORAGE_QUERY_PROPERTY (no admin
//! needed), partition-table ID via IOCTL_DISK_GET_DRIVE_LAYOUT_EX (admin).

use windows::Win32::Foundation::GENERIC_READ;

use crate::report::{Item, Section};
use crate::util::{self, cstr_at, err_value, guid_from_bytes, guid_string, u32_at};

const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002D_1400;
const IOCTL_DISK_GET_DRIVE_LAYOUT_EX: u32 = 0x0007_0050;

const BUS_TYPES: [&str; 20] = [
    "Unknown", "SCSI", "ATAPI", "ATA", "1394", "SSA", "Fibre", "USB", "RAID", "iSCSI", "SAS", "SATA", "SD",
    "MMC", "Virtual", "FileBackedVirtual", "Spaces", "NVMe", "SCM", "UFS",
];

pub fn section() -> Section {
    let mut s = Section::new("disks", "DISKS");
    for n in 0..32 {
        let path = format!(r"\\.\PhysicalDrive{n}");
        let Ok(h) = util::open_device(&path, 0) else { continue };
        let Some((model, serial, bus)) = descriptor(&h) else { continue };
        s = s.item(
            Item::new()
                .add("model", model)
                .add("serial", serial)
                .add("bus", bus)
                .add("disk_id", disk_id(&path))
        );
    }
    s
}

/// A disk's serial as Windows reports it and as the drive itself does.
pub struct Identity {
    pub model: String,
    pub serial: String,
    pub bus: String,
    /// Serial number first, then NVMe namespace IDs. Empty if the drive can't
    /// be asked.
    pub drive_ids: Vec<String>,
}

pub fn identities() -> Vec<Identity> {
    (0..32)
        .filter_map(|n| {
            let h = util::open_device(&format!(r"\\.\PhysicalDrive{n}"), 0).ok()?;
            let (model, serial, bus) = descriptor(&h)?;
            // Drives behind RAID controllers and USB adapters aren't asked.
            let drive_ids = match bus.as_str() {
                "NVMe" => nvme_ids(&h),
                "SATA" | "ATA" => ata_serial(&h),
                _ => Vec::new(),
            };
            Some(Identity { model, serial, bus, drive_ids })
        })
        .collect()
}

const ADAPTER_PROTOCOL_PROPERTY: u32 = 49;
const DEVICE_PROTOCOL_PROPERTY: u32 = 50;
const PROTOCOL_ATA: u32 = 2;
const PROTOCOL_NVME: u32 = 3;

/// Asks for the drive's identify data through the documented read-only query,
/// not a pass-through command, so the storage driver stays in control.
fn identify(h: &util::Handle, property: u32, protocol: u32, request: u32, sub: u32, len: u32) -> Option<Vec<u8>> {
    // STORAGE_PROPERTY_QUERY header, then STORAGE_PROTOCOL_SPECIFIC_DATA (40
    // bytes): protocol, data type (1 = identify), request, sub-request, data
    // offset, data length. The buffer also has room for the reply.
    const SPECIFIC: u32 = 40;
    let mut query = vec![0u8; (8 + SPECIFIC + len) as usize];
    for (i, v) in [property, 0, protocol, 1, request, sub, SPECIFIC, len].into_iter().enumerate() {
        query[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
    }
    let out = util::ioctl(h, IOCTL_STORAGE_QUERY_PROPERTY, &query, query.len()).ok()?;
    let start = 8 + u32_at(&out, 8 + 16)? as usize;
    let data = out.get(start..start.checked_add(len as usize)?)?;
    data.iter().any(|b| *b != 0).then(|| data.to_vec())
}

fn nvme_ids(h: &util::Handle) -> Vec<String> {
    let Some(controller) = identify(h, ADAPTER_PROTOCOL_PROPERTY, PROTOCOL_NVME, 1, 0, 4096) else { return Vec::new() };
    let mut ids = vec![text(&controller[4..24])];
    if let Some(ns) = identify(h, DEVICE_PROTOCOL_PROPERTY, PROTOCOL_NVME, 0, 1, 4096) {
        // NGUID and EUI-64
        ids.extend([&ns[104..120], &ns[120..128]].into_iter().filter(|b| b.iter().any(|x| *x != 0)).map(util::hex));
    }
    ids.retain(|s| !s.is_empty());
    ids
}

fn ata_serial(h: &util::Handle) -> Vec<String> {
    let Some(data) = identify(h, ADAPTER_PROTOCOL_PROPERTY, PROTOCOL_ATA, 0, 0, 512) else { return Vec::new() };
    // Words 10-19, with the two characters in each word swapped.
    let bytes: Vec<u8> = data[20..40].chunks(2).flat_map(|w| [w[1], w[0]]).collect();
    Some(text(&bytes)).filter(|s| !s.is_empty()).into_iter().collect()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).trim_matches(['\0', ' ']).to_string()
}

/// Parses STORAGE_DEVICE_DESCRIPTOR into (model, serial, bus type).
fn descriptor(h: &util::Handle) -> Option<(String, String, String)> {
    // STORAGE_PROPERTY_QUERY { StorageDeviceProperty, PropertyStandardQuery, [0] }
    let query = [0u8; 12];
    let d = util::ioctl(h, IOCTL_STORAGE_QUERY_PROPERTY, &query, 4096).ok()?;
    let at = |off| cstr_at(&d, u32_at(&d, off).unwrap_or(0) as usize);
    let model = [at(12), at(16)].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join(" ");
    let bus = u32_at(&d, 28).and_then(|b| BUS_TYPES.get(b as usize)).copied().unwrap_or("Unknown");
    Some((model, at(24), bus.to_string()))
}

/// GPT disk GUID or MBR disk signature.
fn disk_id(path: &str) -> String {
    let layout = util::open_device(path, GENERIC_READ.0)
        .and_then(|h| util::ioctl(&h, IOCTL_DISK_GET_DRIVE_LAYOUT_EX, &[], 64 * 1024));
    let d = match layout {
        Ok(d) => d,
        Err(e) => return err_value(&e),
    };
    match u32_at(&d, 0) {
        Some(0) => u32_at(&d, 8).map(|sig| format!("MBR {sig:08X}")).unwrap_or_default(),
        Some(1) => d.get(8..24).and_then(guid_from_bytes).map(|g| format!("GPT {}", guid_string(&g))).unwrap_or_default(),
        _ => "RAW".into(),
    }
}
