# cdm-host

A **pure-Rust**, cross-platform host for the system **Widevine CDM**
(`libwidevinecdm.so`, `libwidevinecdm.dylib`, `widevinecdm.dll`). It loads the
CDM shipped with Chrome/Brave/Chromium (or downloaded via Mozilla's GMP
manifest) and drives it directly through its official
`cdm::ContentDecryptionModule` vtable interface (probing ABI `v12 -> v11 -> v10`)
with **no C/C++ compiler required** to build or cross-compile:

* configure a **server certificate** for privacy mode,
* create and close concurrent license **sessions** (with key status, expiration, and renewal messages),
* accept license **responses** (loading content keys), and
* **decrypt** CENC and CBCS buffers (zero extra copy, plus `decrypt_into` for zero-allocation buffer reuse).

No keys are extracted — the CDM keeps its device key sealed and does the work
internally, exactly as a browser does.

## Usage

```rust
use cdm_host::{
    unwrap_service_certificate, CdmHost, EncryptionScheme, InitDataType, SubsampleEntry,
};

// Either point at a CDM yourself…
let cdm = CdmHost::open("/path/to/libwidevinecdm.so")?;

// …or have one ensured under a directory you choose (atomically copied from an
// installed browser, or — with the `download` feature — fetched via Mozilla's
// GMP XML manifest and SHA-512-verified from Google's .crx3 CDN):
let cdm = CdmHost::install_or_open("~/.cache/myapp/widevine")?;

// Optional: Widevine privacy mode
if let Some(inner) = unwrap_service_certificate(&service_cert_response) {
    cdm.set_server_certificate(inner)?;
} else {
    cdm.set_server_certificate(&service_cert_response)?;
}

let mut session = cdm.create_session(InitDataType::Cenc, &pssh_box)?;
let challenge = session.challenge();          // → send to the license server
session.update(&license_response)?;           // ← keys loaded

let mut out = Vec::new();
let subsamples: &[SubsampleEntry] = &[];
cdm.decrypt_into(&sample, &kid, &iv, EncryptionScheme::Cenc, subsamples, &mut out)?;

// Poll elapsed CDM timers between tracks to surface license renewals:
cdm.poll_timers();
let messages = session.take_messages();

session.close()?;                             // also called automatically on Drop
```

## The CDM binary is never shipped

The Widevine CDM is Google's proprietary, non-redistributable binary, so this
crate does not bundle it. [`vendor`] locates or downloads it at runtime:

* [`CdmHost::open`] — you supply the path.
* [`CdmHost::install_or_open`] — ensures it under your dir:
  1. existing copy in target dir,
  2. globally newest dotted-numeric version across all Chromium-family roots
     (including distro, Flatpak, and Snap paths on Linux),
  3. fallback to secondary app caches (Discord/Spotify, including Flatpak/Snap)
     and Firefox/Zen GMP directories,
  4. (feature `download`) SHA-512-verified `.crx3` fetched from Google's CDN
     via Mozilla's GMP update manifest for `linux/x86_64`, `macos/aarch64`,
     `macos/x86_64`, `windows/x86_64`, and `windows/aarch64`.

## Architecture & Build

* **Pure Rust, 64-bit only:** `src/abi.rs` defines `#[repr(C)]` structs and
  Itanium/MSVC vtables matching the vendored `vendor/content_decryption_module.h`
  (BSD, from `chromium.googlesource.com/chromium/cdm`), and `src/loader.rs` loads
  the CDM dynamically via `libloading` (`RTLD_NOW | RTLD_LOCAL` on Unix).
* **No C/C++ compiler required:** Crate consumers only need Rust. ABI layout and
  vtable slot indices are checked in CI via `tests/abi/check_abi.cc` on Linux,
  macOS, and Windows MSVC, plus integration tests against a mock CDM `cdylib`
  (`tests/mock_cdm.rs`).
* **Refcounted module lifetime:** Multiple `CdmHost` instances opened from the
  same library share one refcounted `LoadedModule` (`InitializeCdmModule_4` runs
  once; `DeinitializeCdmModule` runs when the last host drops), each with its own
  `HostState` and `user_data`. `CdmHost` and `CdmSession` are `!Send + !Sync`.
* **Runtime note:** On Linux, Google's prebuilt `libwidevinecdm.so` still links
  `libstdc++.so.6` at runtime.

## Cargo features

* `download` — enable the cross-platform GMP `.crx3` fallback in
  `install_or_open` (pure Rust: `ureq`, `quick-xml`, `serde_json`, `sha2`,
  `zip`). Off by default to keep the base crate light.

## Example

```sh
cargo run --example cdm_challenge -- [cdm_library_path] <pssh_box_file>
```
