# cdm-host

A cross-platform native Rust host for the system **Widevine CDM**
(`libwidevinecdm.so`, `libwidevinecdm.dylib`, `widevinecdm.dll`). It loads the
CDM shipped with Chrome/Brave/Chromium (or downloaded via Mozilla's GMP
manifest) and drives it through its official `cdm::ContentDecryptionModule`
interface (probing ABI `v12 -> v11 -> v10`) to:

* configure a **server certificate** for privacy mode,
* create and close concurrent license **sessions**,
* accept license **responses** (loading content keys), and
* **decrypt** CENC and CBCS buffers.

No keys are extracted — the CDM keeps its device key sealed and does the work
internally, exactly as a browser does.

## Usage

```rust
use cdm_host::{
    unwrap_service_certificate, CdmHost, EncryptionScheme, InitDataType,
};

// Either point at a CDM yourself…
let cdm = CdmHost::open("/path/to/libwidevinecdm.so")?;

// …or have one ensured under a directory you choose (copied from an installed
// browser, or — with the `download` feature — fetched via Mozilla's GMP XML
// manifest and SHA-512-verified from Google's .crx3 CDN):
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
let clear = cdm.decrypt(&sample, &kid, &iv, EncryptionScheme::Cenc, &subsamples)?;
session.close()?;                             // also called automatically on Drop
```

## The CDM binary is never shipped

The Widevine CDM is Google's proprietary, non-redistributable binary, so this
crate does not bundle it. [`vendor`] locates or downloads it at runtime:

* [`CdmHost::open`] — you supply the path.
* [`CdmHost::install_or_open`] — ensures it under your dir:
  1. existing copy in target dir,
  2. globally newest dotted-numeric version across all Chromium-family roots
     (including distro-packaged paths on Linux),
  3. fallback to secondary app caches and Firefox/Zen GMP directories,
  4. (feature `download`) SHA-512-verified `.crx3` fetched from Google's CDN
     via Mozilla's GMP update manifest for `linux/x86_64`, `macos/aarch64`,
     `macos/x86_64`, `windows/x86_64`, and `windows/aarch64`.

## Build

`shim.cc` implements `cdm::Host_10`, `cdm::Host_11`, and `cdm::Host_12` against
the vendored Chromium `content_decryption_module.h` (BSD, from
`chromium.googlesource.com/chromium/cdm`), so vtables are
correct-by-construction. `build.rs` always compiles `shim.cc` via `cc`, which
requires a C++14 compiler (`g++`, `clang++`, or MSVC).

## Cargo features

* `download` — enable the cross-platform GMP `.crx3` fallback in
  `install_or_open` (pure Rust: `ureq`, `quick-xml`, `serde_json`, `sha2`,
  `zip`). Off by default to keep the base crate light.

## Standalone

This crate has no streaming-service code; it is consumed as a git/crates.io
dependency.
