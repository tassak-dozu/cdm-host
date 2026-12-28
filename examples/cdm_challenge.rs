//! Example: load the system Widevine CDM and emit a real ChromeCDM license
//! challenge from a CENC pssh box.
//!
//! Run: `cargo run --example cdm_challenge -- [cdm_library_path] <pssh_box_file>`
//! The pssh file is the raw CENC pssh box. With no path arg, a CDM is located
//! on the system automatically.

use base64::Engine;

use cdm_host::{vendor, CdmHost, InitDataType};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cdm_path = std::env::args()
        .nth(1)
        .map(std::path::PathBuf::from)
        .or_else(vendor::locate_system_cdm)
        .ok_or("no CDM path given and none found on the system")?;
    let pssh_path = std::env::args()
        .nth(2)
        .unwrap_or_else(|| "/tmp/pssh.bin".to_string());
    let pssh = std::fs::read(&pssh_path)?;
    println!(
        "CDM: {}\npssh box: {} bytes",
        cdm_path.display(),
        pssh.len()
    );

    let cdm = CdmHost::open(&cdm_path)?;
    println!(
        "✓ CDM opened + initialized (ABI v{}, version={})",
        cdm.abi_version(),
        cdm.cdm_version().unwrap_or("unknown")
    );

    let session = cdm.create_session(InitDataType::Cenc, &pssh)?;
    let challenge = session.challenge();
    println!(
        "✓ session {} created, challenge generated: {} bytes",
        session.id(),
        challenge.len()
    );

    let looks_chromecdm = challenge.windows(9).any(|w| w == b"ChromeCDM");
    println!("  contains \"ChromeCDM\": {looks_chromecdm}");
    println!(
        "  base64: {}",
        base64::engine::general_purpose::STANDARD.encode(challenge)
    );
    Ok(())
}
