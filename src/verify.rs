//! The Integrity tab: reads the same identifier through independent paths and
//! reports where they disagree. Everything here runs in user mode, so a match
//! means "no inconsistency found", not proof that an identifier is genuine.

use windows::Win32::System::Registry::HKEY_LOCAL_MACHINE as HKLM;

use crate::collect::{cpu, disks, smbios::Smbios, tpm::EkSources};
use crate::report::{Item, Section};
use crate::ui::view::is_placeholder;
use crate::util::{reg_string, sha256};

const MATCH: &str = "match";
/// Two sources that must agree don't.
const MISMATCH: &str = "mismatch";
/// Unusual, but with possible innocent explanations.
const SUSPICIOUS: &str = "suspicious";
const UNAVAILABLE: &str = "unavailable";

pub fn sections(firmware: Option<&Smbios>, copy: Option<&Smbios>, ek: &EkSources) -> Vec<Section> {
    let cpu = cpu::signature();
    let mut out = vec![
        smbios_section(firmware, copy),
        uuid_section(firmware),
        Section::new("integrity_disks", "DISK SERIALS").items(disks::identities().iter().map(disk_row)).note("no disks found"),
        tpm_section(ek),
        cpu_section(&cpu, firmware),
        plausibility(firmware, ek, &cpu.vendor),
    ];
    let (verdict, checks) = summarize(&out);
    out.insert(
        0,
        Section::new("integrity", "INTEGRITY").item(
            Item::new()
                .add("verdict", verdict)
                .add("checks", checks)
                .add("note", "Not proof of genuine IDs: a kernel driver or modified firmware can fake every source."),
        ),
    );
    out
}

fn summarize(sections: &[Section]) -> (String, String) {
    let count = |r: &str| sections.iter().flat_map(|s| &s.items).filter(|i| i.get("result") == Some(r)).count();
    let (ok, bad, odd, na) = (count(MATCH), count(MISMATCH), count(SUSPICIOUS), count(UNAVAILABLE));
    let verdict = match (ok, bad, odd) {
        (0, 0, 0) => "nothing could be checked".to_string(),
        (_, 0, 0) => "no inconsistencies found".to_string(),
        (_, 0, n) => format!("{n} suspicious"),
        (_, n, 0) => format!("{n} mismatched"),
        (_, n, m) => format!("{n} mismatched, {m} suspicious"),
    };
    (verdict, format!("{ok} matched · {bad} mismatched · {odd} suspicious · {na} unavailable"))
}

/// The second value is shown only when it differs.
fn row(check: &str, value: &str, source: &str, other: &str, result: &str, detail: &str) -> Item {
    Item::new()
        .add("check", check)
        .add("value", value)
        .add("compared_with", source)
        .add("other_value", if result == MATCH { "" } else { other })
        .add("result", result)
        .add("detail", detail)
}

/// For values that identify a model rather than this PC, so they aren't masked.
fn public(mut item: Item) -> Item {
    for (key, _) in &mut item.0 {
        *key = match *key {
            "value" => "reading",
            "other_value" => "other_reading",
            k => k,
        };
    }
    item
}

/// Compares two texts ignoring case, braces and repeated spaces. `None` when
/// neither source has a value; `differ` is the result for unequal values.
fn compare(check: &str, value: &str, source: &str, other: &str, differ: &str) -> Option<Item> {
    let norm =
        |s: &str| s.trim_matches(['{', '}', ' ']).split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase();
    let (a, b) = (norm(value), norm(other));
    let (result, detail) = match (a.is_empty(), b.is_empty()) {
        (true, true) => return None,
        (false, false) if a == b => (MATCH, ""),
        (false, false) => (differ, ""),
        _ => (UNAVAILABLE, "only one source has a value"),
    };
    Some(row(check, value, source, other, result, detail))
}

// ---------------------------------------------------------------------------
// SMBIOS

fn smbios_section(firmware: Option<&Smbios>, copy: Option<&Smbios>) -> Section {
    const TABLE: &str = "registry table";
    const BIOS: &str = r"HARDWARE\DESCRIPTION\System\BIOS";

    let s = Section::new("integrity_smbios", "SMBIOS");
    let Some(fw) = firmware else { return s.note("SMBIOS table unavailable") };
    let mut items = Vec::new();
    if let Some(copy) = copy {
        let size = |t: &Smbios| format!("{} entries", t.len());
        let (result, detail) = match fw.matches_copy(copy) {
            true => (MATCH, "Windows leaves serials out of this copy"),
            false => (SUSPICIOUS, "something besides the blanked serials differs"),
        };
        items.push(public(row("Whole table", &size(fw), TABLE, &size(copy), result, detail)));
    } else {
        items.push(row("Whole table", "", TABLE, "", UNAVAILABLE, "Windows has no saved copy"));
    }

    for (name, here, value) in fw.names() {
        let other = reg_string(HKLM, BIOS, value).unwrap_or_default();
        items.extend(compare(name, &here, "registry values", &other, MISMATCH).map(public));
    }
    s.items(items)
}

/// Windows' hardware ID is normally the SMBIOS UUID, but Windows derives its
/// own when the firmware has no usable one, so a difference isn't conclusive.
fn uuid_section(firmware: Option<&Smbios>) -> Section {
    let s = Section::new("integrity_uuid", "SYSTEM UUID").note("the firmware has no unique UUID");
    let Some(uuid) = firmware.map(Smbios::uuid).filter(|u| !is_generic_uuid(u)) else { return s };
    let last = reg_string(HKLM, r"SYSTEM\HardwareConfig", "LastConfig").unwrap_or_default().to_uppercase();
    s.items(compare("System UUID", &uuid, "Windows hardware config", &last, SUSPICIOUS))
}

// ---------------------------------------------------------------------------
// Disks

fn disk_row(d: &disks::Identity) -> Item {
    const SOURCE: &str = "drive's own reply";
    let name = if d.model.is_empty() { "Unknown disk" } else { &d.model };
    let Some(first) = d.drive_ids.first() else {
        let detail = match d.bus.as_str() {
            "RAID" | "Spaces" => "the RAID driver hides the physical drive",
            "USB" => "not checked for USB drives",
            "Virtual" | "FileBackedVirtual" => "virtual disk",
            _ => "the drive or its driver didn't answer",
        };
        return row(name, &d.serial, SOURCE, "", UNAVAILABLE, detail);
    };
    let (result, detail) = if d.serial.is_empty() {
        (UNAVAILABLE, "Windows reports no serial")
    } else if d.drive_ids.iter().any(|id| same_serial(&d.serial, id)) {
        (MATCH, "")
    } else if !d.serial.contains('_') {
        (MISMATCH, "")
    } else if d.drive_ids.len() == 1 {
        // `0025_3856_91B0_1234.` is an NVMe namespace ID. Without one from the
        // drive, it can't be compared with the drive's serial number.
        (UNAVAILABLE, "different kinds of ID")
    } else {
        (SUSPICIOUS, "matches neither the serial nor the namespace ID")
    };
    row(name, &d.serial, SOURCE, first, result, detail)
}

/// Same serial, allowing for the ways drivers rewrite it: punctuation, case,
/// swapped byte pairs and hex-encoded text.
fn same_serial(a: &str, b: &str) -> bool {
    let norm = |s: &str| s.chars().filter(char::is_ascii_alphanumeric).collect::<String>().to_ascii_uppercase();
    let swap = |s: &str| s.as_bytes().chunks(2).flat_map(|c| c.iter().rev()).map(|b| *b as char).collect::<String>();
    let unhex = |s: &str| {
        let byte = |c: &[u8]| u8::from_str_radix(std::str::from_utf8(c).ok()?, 16).ok().filter(|_| c.len() == 2);
        let bytes: Option<Vec<u8>> = s.as_bytes().chunks(2).map(byte).collect();
        bytes.unwrap_or_default().into_iter().map(char::from).collect::<String>()
    };
    let b = norm(b);
    let decoded = unhex(&norm(a));
    !b.is_empty() && [a.to_string(), swap(a.trim()), swap(&decoded), decoded].iter().any(|v| norm(v) == b)
}

// ---------------------------------------------------------------------------
// TPM

fn tpm_section(ek: &EkSources) -> Section {
    const RAW: &str = "TPM's own reply";
    // Shortened: enough to compare by eye. It covers just the key, so it isn't
    // the same as the EK hash in the Security tab.
    let hash = |k: &[u8]| if k.is_empty() { String::new() } else { sha256(k)[..16].to_string() };
    let mut items = Vec::new();
    for (name, windows, raw) in [("RSA key", &ek.rsa, &ek.raw_rsa), ("ECC key", &ek.ecc, &ek.raw_ecc)] {
        let (result, detail) = match (windows.is_empty(), raw.is_empty()) {
            (true, true) => continue,
            (false, false) => (if windows == raw { MATCH } else { MISMATCH }, ""),
            (false, true) => (UNAVAILABLE, "key isn't kept loaded in the TPM"),
            (true, false) => (UNAVAILABLE, "Windows reports no key"),
        };
        items.push(row(name, &hash(windows), RAW, &hash(raw), result, detail));
    }
    for cert in &ek.certs {
        let (name, key) = if cert.rsa { ("RSA key", &ek.rsa) } else { ("ECC key", &ek.ecc) };
        let source = if cert.in_tpm { "certificate in the TPM" } else { "certificate saved by Windows" };
        let (result, detail) = if key.is_empty() {
            (UNAVAILABLE, "Windows reports no key")
        } else if cert.public_key.windows(key.len()).any(|w| w == key) {
            (MATCH, "")
        } else if cert.in_tpm {
            (MISMATCH, "certificate is for another key")
        } else {
            (SUSPICIOUS, "certificate is for another key, maybe an earlier TPM")
        };
        items.push(row(name, &hash(key), source, "", result, detail));
    }
    Section::new("integrity_tpm", "TPM ENDORSEMENT KEY").items(items).note("no TPM key could be read")
}

// ---------------------------------------------------------------------------
// CPU

fn cpu_section(cpu: &cpu::Signature, sm: Option<&Smbios>) -> Section {
    const KEY: &str = r"HARDWARE\DESCRIPTION\System\CentralProcessor\0";

    let s = Section::new("integrity_cpu", "CPU");
    let Some(&first) = cpu.signatures.first() else { return s.note("CPUID isn't available on this processor") };
    let reg = |name| reg_string(HKLM, KEY, name).unwrap_or_default();
    let hex = |v: u32| format!("{v:08X}");

    let threads = format!("all {} threads", cpu.signatures.len());
    let mut items = vec![match cpu.signatures.iter().find(|s| **s != first) {
        None => row("Signature", &hex(first), &threads, "", MATCH, ""),
        Some(o) => row("Signature", &hex(first), &threads, &hex(*o), SUSPICIOUS, "cores report different signatures"),
    }];
    // Only the signature: the feature bits next to it depend on BIOS settings.
    if let Some(v) = sm.and_then(Smbios::cpu_signature) {
        items.extend(compare("Signature", &hex(first), "SMBIOS", &hex(v), MISMATCH));
    }
    let (family, model, stepping) = cpu::decode(first);
    // The registry text starts with the architecture ("AMD64 Family 23 ...").
    let identifier = reg("Identifier");
    let identifier = identifier.find("Family").map(|i| &identifier[i..]).unwrap_or("");
    let decoded = format!("Family {family} Model {model} Stepping {stepping}");
    items.extend(compare("Model", &decoded, "registry", identifier, MISMATCH));
    items.extend(compare("Vendor", &cpu.vendor, "registry", &reg("VendorIdentifier"), MISMATCH));
    items.extend(compare("Name", &cpu.brand, "registry", &reg("ProcessorNameString"), MISMATCH));
    s.items(items.into_iter().map(public))
}

// ---------------------------------------------------------------------------
// Values that are unlikely on genuine hardware

fn plausibility(sm: Option<&Smbios>, ek: &EkSources, cpu_vendor: &str) -> Section {
    let item = |check: &str, value: &str, detail: &str| {
        let result = if detail.is_empty() { MATCH } else { SUSPICIOUS };
        Item::new().add("check", check).add("value", value).add("result", result).add("detail", detail)
    };
    let mut items = Vec::new();
    if let Some(sm) = sm {
        let uuid = sm.uuid();
        let generic = "a default shared by many PCs; some boards ship this way";
        items.push(item("System UUID is unique", &uuid, if is_generic_uuid(&uuid) { generic } else { "" }));

        let mut serials = sm.memory_serials();
        serials.retain(|s| !s.is_empty() && !is_placeholder(s));
        if serials.len() > 1 {
            let repeated = (1..serials.len()).find(|&i| serials[..i].contains(&serials[i]));
            items.push(match repeated {
                Some(i) => item("RAM serials differ", &serials[i], "two modules share a serial"),
                None => item("RAM serials differ", "", ""),
            });
        }
    }
    // Firmware TPMs are part of the processor or its chipset.
    let expected = match ek.manufacturer.trim() {
        "AMD" => Some("AuthenticAMD"),
        "INTC" => Some("GenuineIntel"),
        _ => None,
    };
    if let Some(expected) = expected.filter(|_| !cpu_vendor.is_empty()) {
        let detail = if expected == cpu_vendor { "" } else { "a firmware TPM must come from the CPU's maker" };
        items.push(item("Firmware TPM fits the CPU", "", detail));
    }
    Section::new("integrity_plausibility", "PLAUSIBILITY").items(items).note("nothing to check")
}

fn is_generic_uuid(uuid: &str) -> bool {
    // The second one is the default in AMI firmware.
    !uuid.contains('-') || uuid == "03000200-0400-0500-0006-000700080009"
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collect::tpm::EkCert;

    fn result(i: Option<Item>) -> String {
        i.and_then(|i| i.get("result").map(str::to_string)).unwrap_or_default()
    }

    fn disk(serial: &str, bus: &str, ids: &[&str]) -> String {
        result(Some(disk_row(&disks::Identity {
            model: "M".into(),
            serial: serial.into(),
            bus: bus.into(),
            drive_ids: ids.iter().map(|s| s.to_string()).collect(),
        })))
    }

    #[test]
    fn compares_text() {
        assert_eq!(result(compare("x", "{AB-1}", "s", "ab-1", MISMATCH)), MATCH);
        assert_eq!(result(compare("x", "A  B", "s", "A B ", MISMATCH)), MATCH);
        assert_eq!(result(compare("x", "A", "s", "B", MISMATCH)), MISMATCH);
        assert_eq!(result(compare("x", "A", "s", "", MISMATCH)), UNAVAILABLE);
        assert!(compare("x", "", "s", "", MISMATCH).is_none());
    }

    #[test]
    fn recognizes_rewritten_serials() {
        assert!(same_serial("S3Z9NB0K", "S3Z9NB0K  "));
        assert!(same_serial("0025_3856_91B0_1234.", "0025385691B01234"));
        assert!(same_serial("3S9ZBNK0", "S3Z9NB0K")); // swapped pairs
        assert!(same_serial("53335A39", "S3Z9")); // hex text
        assert!(same_serial("3353395A", "S3Z9")); // hex text, swapped pairs
        assert!(!same_serial("S3Z9NB0K", "S3Z9NB0L"));
        assert!(!same_serial("", ""));
    }

    #[test]
    fn judges_disks() {
        assert_eq!(disk("ABC123", "NVMe", &["ABC123"]), MATCH);
        assert_eq!(disk("FAKE01", "SATA", &["ABC123"]), MISMATCH);
        assert_eq!(disk("0025_3856_91B0_1234.", "NVMe", &["ABC123"]), UNAVAILABLE);
        assert_eq!(disk("0025_3856_91B0_1234.", "NVMe", &["ABC123", "0025385691B01235"]), SUSPICIOUS);
        assert_eq!(disk("ABC123", "RAID", &[]), UNAVAILABLE);
    }

    #[test]
    fn judges_tpm_keys() {
        let key = vec![7u8; 256];
        let cert = |k: &[u8], in_tpm| EkCert { rsa: true, public_key: [&[0x30, 0x82], k].concat(), in_tpm };
        let s = tpm_section(&EkSources {
            rsa: key.clone(),
            raw_rsa: vec![8u8; 256],
            certs: vec![cert(&key, true), cert(&[9; 256], true), cert(&[9; 256], false)],
            ..Default::default()
        });
        let results: Vec<_> = s.items.iter().filter_map(|i| i.get("result")).collect();
        assert_eq!(results, [MISMATCH, MATCH, MISMATCH, SUSPICIOUS]);
        assert_eq!(summarize(&[s]).0, "2 mismatched, 1 suspicious");
    }

    #[test]
    fn flags_foreign_firmware_tpm() {
        let ek = EkSources { manufacturer: "AMD".into(), ..Default::default() };
        assert_eq!(plausibility(None, &ek, "AuthenticAMD").items[0].get("result"), Some(MATCH));
        assert_eq!(plausibility(None, &ek, "GenuineIntel").items[0].get("result"), Some(SUSPICIOUS));
    }

    /// Prints the tab for this PC, masked. Skips the network collectors.
    #[test]
    #[ignore = "reads this PC's hardware; run with --ignored --nocapture"]
    fn show_this_pc() {
        use crate::collect::{smbios, tpm};
        use crate::ui::view;
        let (fw, copy, (_, ek)) = (smbios::read(), smbios::read_registry_copy(), tpm::read());
        let s = sections(fw.as_ref(), copy.as_ref(), &ek);
        println!("{}", view::to_ansi(&view::cards(&s, 119, &view::Opts { mask: true }), false));
    }
}
