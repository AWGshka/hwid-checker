//! CPU identity straight from the CPUID instruction.

use windows::Win32::System::SystemInformation::{
    GetLogicalProcessorInformation, RelationProcessorCore, SYSTEM_LOGICAL_PROCESSOR_INFORMATION,
};

use crate::report::{Item, Section};
use super::smbios::{self, Smbios};

pub fn section(sm: Option<&Smbios>) -> Section {
    let (vendor, brand, id) = cpuid();
    let (cores, threads) = topology();
    Section::new("cpu", "CPU").item(
        Item::new()
            .add("name", brand)
            .add("id", id)
            .add("vendor", vendor)
            .add("cores", cores.to_string())
            .add("threads", threads.to_string())
            .add("serial", smbios::cpu_serial(sm)),
    )
}

/// CPUID identity for the integrity checks.
pub struct Signature {
    pub vendor: String,
    pub brand: String,
    /// Leaf 1 EAX of every logical processor in this processor group.
    pub signatures: Vec<u32>,
}

#[cfg(target_arch = "x86_64")]
#[allow(unused_unsafe)]
pub fn signature() -> Signature {
    use windows::Win32::System::Threading::{GetCurrentThread, SetThreadAffinityMask};
    let (vendor, brand, _) = cpuid();
    // A separate thread, so the caller's affinity stays as it was.
    let signatures = std::thread::spawn(|| {
        (0..usize::BITS)
            .filter(|i| unsafe { SetThreadAffinityMask(GetCurrentThread(), 1 << i) } != 0)
            .map(|_| unsafe { std::arch::x86_64::__cpuid(1) }.eax)
            .collect()
    })
    .join()
    .unwrap_or_default();
    Signature { vendor, brand, signatures }
}

#[cfg(not(target_arch = "x86_64"))]
pub fn signature() -> Signature {
    let (vendor, brand, _) = cpuid();
    Signature { vendor, brand, signatures: Vec::new() }
}

/// (family, model, stepping) the way Windows writes them in the registry.
pub fn decode(eax: u32) -> (u32, u32, u32) {
    let base = eax >> 8 & 0xF;
    let family = if base == 0xF { base + (eax >> 20 & 0xFF) } else { base };
    let low = eax >> 4 & 0xF;
    let model = if matches!(base, 0x6 | 0xF) { (eax >> 16 & 0xF) << 4 | low } else { low };
    (family, model, eax & 0xF)
}

#[cfg(test)]
#[test]
fn decodes_signatures() {
    assert_eq!(decode(0x0087_0F10), (23, 113, 0)); // Ryzen 5 3600
    assert_eq!(decode(0x0009_0672), (6, 151, 2)); // Core i9-12900K
}

/// (physical cores, logical processors)
fn topology() -> (u32, u32) {
    let mut len = 0u32;
    unsafe {
        let _ = GetLogicalProcessorInformation(None, &mut len);
        let n = len as usize / size_of::<SYSTEM_LOGICAL_PROCESSOR_INFORMATION>();
        let mut buf = vec![SYSTEM_LOGICAL_PROCESSOR_INFORMATION::default(); n];
        if GetLogicalProcessorInformation(Some(buf.as_mut_ptr()), &mut len).is_err() {
            return (0, 0);
        }
        buf.iter()
            .filter(|i| i.Relationship == RelationProcessorCore)
            .fold((0, 0), |(c, t), i| (c + 1, t + i.ProcessorMask.count_ones()))
    }
}

/// Returns (vendor, brand string, ProcessorId). ProcessorId is leaf 1 EDX:EAX,
/// the same value WMI reports as Win32_Processor.ProcessorId.
#[cfg(target_arch = "x86_64")]
#[allow(unused_unsafe)]
fn cpuid() -> (String, String, String) {
    use std::arch::x86_64::__cpuid;
    let text = |bytes: Vec<u8>| String::from_utf8_lossy(&bytes).trim_matches(['\0', ' ']).to_string();
    unsafe {
        let l0 = __cpuid(0);
        let vendor = [l0.ebx, l0.edx, l0.ecx].iter().flat_map(|r| r.to_le_bytes()).collect();

        let mut brand = Vec::new();
        if __cpuid(0x8000_0000).eax >= 0x8000_0004 {
            for leaf in 0x8000_0002..=0x8000_0004u32 {
                let r = __cpuid(leaf);
                for reg in [r.eax, r.ebx, r.ecx, r.edx] {
                    brand.extend(reg.to_le_bytes());
                }
            }
        }

        let l1 = __cpuid(1);
        (text(vendor), text(brand), format!("{:08X}{:08X}", l1.edx, l1.eax))
    }
}

#[cfg(not(target_arch = "x86_64"))]
fn cpuid() -> (String, String, String) {
    use windows::Win32::System::Registry::HKEY_LOCAL_MACHINE;
    const KEY: &str = r"HARDWARE\DESCRIPTION\System\CentralProcessor\0";
    let get = |name| crate::util::reg_string(HKEY_LOCAL_MACHINE, KEY, name).unwrap_or_default();
    (get("VendorIdentifier"), get("ProcessorNameString"), String::new())
}
