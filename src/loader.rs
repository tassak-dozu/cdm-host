//! Refcounted dynamic library loader for Widevine CDM modules.
//!
//! Uses `RTLD_NOW | RTLD_LOCAL` on Unix and `LoadLibraryW` (via `libloading`) on
//! Windows, keyed by canonical path so `InitializeCdmModule_4` runs once per
//! loaded library and `DeinitializeCdmModule` runs when the last `CdmHost`
//! referencing that library is dropped.

use std::collections::HashMap;
use std::ffi::{c_char, c_int, c_void, CStr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, OnceLock, Weak};

use libloading::Library;

use crate::abi::{
    CdmInstance, CdmRaw, CreateCdmInstanceFn, DeinitModuleFn, GetCdmVersionFn, InitModuleFn,
    CDM_MODULE_VERSION_10, CDM_MODULE_VERSION_11, CDM_MODULE_VERSION_12,
};
use crate::error::{Error, Result};
use crate::host::{HostObject, HostState};

const KEY_SYSTEM_WIDEVINE: &[u8] = b"com.widevine.alpha";
const PROBE_VERSIONS: [c_int; 3] = [
    CDM_MODULE_VERSION_12,
    CDM_MODULE_VERSION_11,
    CDM_MODULE_VERSION_10,
];

pub struct LoadedModule {
    key: PathBuf,
    // Declared before `library` so symbols remain valid during deinit.
    deinit: Option<DeinitModuleFn>,
    create: CreateCdmInstanceFn,
    pub cdm_version: Option<String>,
    library: Option<Library>,
}

// Function pointers and Library handle stay valid until LoadedModule drops, and
// module loading/deinit are serialized through `MODULES`.
unsafe impl Send for LoadedModule {}
unsafe impl Sync for LoadedModule {}

struct ModuleRegistry {
    map: Mutex<HashMap<PathBuf, Weak<LoadedModule>>>,
    cond: Condvar,
}

impl LoadedModule {
    pub fn open(path: &Path) -> Result<Arc<Self>> {
        let key = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let reg = registry();
        let mut map = reg.map.lock().unwrap_or_else(|e| e.into_inner());
        while let Some(existing) = map.get(&key) {
            if let Some(arc) = existing.upgrade() {
                return Ok(arc);
            }
            // Wait for the dropping thread to finish DeinitializeCdmModule,
            // unload the library, and remove the dead entry before re-opening.
            map = reg.cond.wait(map).unwrap_or_else(|e| e.into_inner());
        }

        let library = load_library(path).map_err(|e| Error::Load {
            path: path.to_path_buf(),
            source: Box::new(e),
        })?;

        let init: InitModuleFn = unsafe {
            *library
                .get::<InitModuleFn>(b"InitializeCdmModule_4\0")
                .map_err(|e| Error::MissingSymbol {
                    path: path.to_path_buf(),
                    symbol: "InitializeCdmModule_4",
                    source: Box::new(e),
                })?
        };
        let create: CreateCdmInstanceFn = unsafe {
            *library
                .get::<CreateCdmInstanceFn>(b"CreateCdmInstance\0")
                .map_err(|e| Error::MissingSymbol {
                    path: path.to_path_buf(),
                    symbol: "CreateCdmInstance",
                    source: Box::new(e),
                })?
        };
        let deinit: Option<DeinitModuleFn> = unsafe {
            library
                .get::<DeinitModuleFn>(b"DeinitializeCdmModule\0")
                .ok()
                .map(|s| *s)
        };
        let get_version: Option<GetCdmVersionFn> = unsafe {
            library
                .get::<GetCdmVersionFn>(b"GetCdmVersion\0")
                .ok()
                .map(|s| *s)
        };

        unsafe { init() };

        let cdm_version = get_version.and_then(|f| {
            let ptr = unsafe { f() };
            if ptr.is_null() {
                None
            } else {
                Some(
                    unsafe { CStr::from_ptr(ptr) }
                        .to_string_lossy()
                        .into_owned(),
                )
            }
        });

        let module = Arc::new(Self {
            key: key.clone(),
            deinit,
            create,
            cdm_version,
            library: Some(library),
        });
        map.insert(key, Arc::downgrade(&module));
        Ok(module)
    }

    /// Create a CDM instance bound to `host`.
    ///
    /// # Safety
    /// `host` must be a valid, uniquely owned heap pointer that remains pinned
    /// and outlives the returned `CdmInstance`.
    pub unsafe fn create_instance(&self, host: *mut HostObject) -> Result<(CdmInstance, i32)> {
        let ks_ptr = KEY_SYSTEM_WIDEVINE.as_ptr().cast::<c_char>();
        let ks_len = KEY_SYSTEM_WIDEVINE.len() as u32;
        for version in PROBE_VERSIONS {
            {
                let host_ref = &*host;
                *host_ref.state.borrow_mut() = HostState::default();
                host_ref.set_abi_version(version);
            }
            let user_data = host.cast::<c_void>();
            let inst = (self.create)(version, ks_ptr, ks_len, get_cdm_host, user_data);
            if !inst.is_null() {
                return Ok((CdmInstance::from_raw(inst.cast::<CdmRaw>()), version));
            }
        }
        Err(Error::UnsupportedAbi(self.key.clone()))
    }
}

impl Drop for LoadedModule {
    fn drop(&mut self) {
        // Hold the registry lock across DeinitializeCdmModule, library unload, and
        // map removal so concurrent open() calls wait until teardown completes.
        let reg = registry();
        let mut map = reg.map.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(deinit) = self.deinit {
            unsafe { deinit() };
        }
        drop(self.library.take());
        if map.get(&self.key).is_some_and(|w| w.strong_count() == 0) {
            map.remove(&self.key);
        }
        reg.cond.notify_all();
    }
}

fn registry() -> &'static ModuleRegistry {
    static MODULES: OnceLock<ModuleRegistry> = OnceLock::new();
    MODULES.get_or_init(|| ModuleRegistry {
        map: Mutex::new(HashMap::new()),
        cond: Condvar::new(),
    })
}

#[cfg(unix)]
fn load_library(path: &Path) -> std::result::Result<Library, libloading::Error> {
    use libloading::os::unix::{Library as UnixLibrary, RTLD_LOCAL, RTLD_NOW};
    unsafe { UnixLibrary::open(Some(path), RTLD_NOW | RTLD_LOCAL) }.map(Library::from)
}

#[cfg(not(unix))]
fn load_library(path: &Path) -> std::result::Result<Library, libloading::Error> {
    unsafe { Library::new(path) }
}

unsafe extern "C" fn get_cdm_host(
    host_interface_version: c_int,
    user_data: *mut c_void,
) -> *mut c_void {
    if user_data.is_null() {
        return std::ptr::null_mut();
    }
    let host = &*user_data.cast::<HostObject>();
    if host_interface_version == host.abi_version.get() {
        user_data
    } else {
        std::ptr::null_mut()
    }
}
