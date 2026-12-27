// Cross-platform C++ host shim for a system Widevine CDM driven through its
// official cdm::ContentDecryptionModule interface (probes v12 -> v11 -> v10).
//
// No keys are extracted and no host/VMP certificates are forged: the CDM keeps
// its device key sealed and performs challenge generation, license validation,
// and CENC/CBCS decryption internally.

#include "content_decryption_module.h"

#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <dlfcn.h>
#endif

using namespace cdm;

namespace {

#if defined(_WIN32)
using LibHandle = HMODULE;

LibHandle lib_open(const char* path) {
  int n = MultiByteToWideChar(CP_UTF8, 0, path, -1, nullptr, 0);
  if (n <= 0) return nullptr;
  std::vector<wchar_t> wide(static_cast<size_t>(n));
  if (MultiByteToWideChar(CP_UTF8, 0, path, -1, wide.data(), n) <= 0) return nullptr;
  return LoadLibraryW(wide.data());
}

void* lib_sym(LibHandle h, const char* name) {
  return reinterpret_cast<void*>(GetProcAddress(h, name));
}

void lib_close(LibHandle h) {
  if (h) FreeLibrary(h);
}
#else
using LibHandle = void*;

LibHandle lib_open(const char* path) { return dlopen(path, RTLD_NOW | RTLD_GLOBAL); }
void* lib_sym(LibHandle h, const char* name) { return dlsym(h, name); }
void lib_close(LibHandle h) {
  if (h) dlclose(h);
}
#endif

class HeapBuffer : public Buffer {
 public:
  explicit HeapBuffer(uint32_t cap) : data_(cap), size_(0) {}
  void Destroy() override { delete this; }
  uint32_t Capacity() const override { return static_cast<uint32_t>(data_.size()); }
  uint8_t* Data() override { return data_.data(); }
  void SetSize(uint32_t size) override { size_ = size; }
  uint32_t Size() const override { return size_; }

 private:
  std::vector<uint8_t> data_;
  uint32_t size_;
};

struct Rejection {
  bool set = false;
  uint32_t exception = 0;
  uint32_t system_code = 0;
  std::string message;
};

struct SessionState {
  bool got_message = false;
  uint32_t message_type = 0;
  std::vector<uint8_t> challenge;
  bool keys_changed = false;
  bool keys_usable = false;
  bool has_key_status = false;
  uint32_t key_status = 0;
  bool closed = false;
};

struct HostState {
  bool initialized = false;
  bool init_ok = false;
  bool resolved = false;
  std::string last_new_session_id;
  Rejection last_rejection;
  uint32_t next_promise_id = 1;
  std::unordered_map<std::string, SessionState> sessions;
  std::vector<std::pair<int64_t, void*>> timers;

  uint32_t alloc_promise() {
    uint32_t id = next_promise_id++;
    if (next_promise_id == 0) next_promise_id = 1;
    return id;
  }

  void clear_rejection() {
    last_rejection = Rejection{};
  }

  void record_rejection(Exception ex, uint32_t sys_code, const char* msg, uint32_t n) {
    last_rejection.set = true;
    last_rejection.exception = static_cast<uint32_t>(ex);
    last_rejection.system_code = sys_code;
    if (msg && n) {
      last_rejection.message.assign(msg, n);
    } else {
      last_rejection.message.clear();
    }
  }

  void record_message(const char* sid, uint32_t sid_len, MessageType type, const char* msg,
                      uint32_t n) {
    std::string id(sid && sid_len ? sid : "", sid_len);
    SessionState& st = sessions[id];
    st.got_message = true;
    st.message_type = static_cast<uint32_t>(type);
    if (msg && n) {
      st.challenge.assign(reinterpret_cast<const uint8_t*>(msg),
                          reinterpret_cast<const uint8_t*>(msg) + n);
    } else {
      st.challenge.clear();
    }
  }

  void record_keys_change(const char* sid, uint32_t sid_len, const uint32_t* statuses, uint32_t n) {
    std::string id(sid && sid_len ? sid : "", sid_len);
    SessionState& st = sessions[id];
    st.keys_changed = true;
    for (uint32_t i = 0; i < n; ++i) {
      if (statuses[i] == 0) {
        st.keys_usable = true;
      } else {
        st.has_key_status = true;
        st.key_status = statuses[i];
      }
    }
  }

  void record_closed(const char* sid, uint32_t sid_len) {
    std::string id(sid && sid_len ? sid : "", sid_len);
    sessions[id].closed = true;
  }
};

// Abstract adapter over ContentDecryptionModule_{10,11,12} so C exports stay version-agnostic.
class CdmAdapter {
 public:
  virtual ~CdmAdapter() = default;
  virtual int version() const = 0;
  virtual void* host_ptr() = 0;
  virtual void initialize() = 0;
  virtual void set_server_certificate(uint32_t pid, const uint8_t* cert, uint32_t len) = 0;
  virtual void create_session(uint32_t pid, InitDataType init_type, const uint8_t* data,
                              uint32_t len) = 0;
  virtual void update_session(uint32_t pid, const char* sid, uint32_t sid_len, const uint8_t* lic,
                              uint32_t len) = 0;
  virtual void close_session(uint32_t pid, const char* sid, uint32_t sid_len) = 0;
  virtual Status decrypt(const InputBuffer_2& in, DecryptedBlock* block) = 0;
  virtual void timer_expired(void* ctx) = 0;
  virtual void destroy_cdm() = 0;
};

template <typename HostIface, typename CdmIface, typename KeyStatusT, typename KeyInfoT>
class TypedHost : public HostIface, public CdmAdapter {
 public:
  explicit TypedHost(HostState* state) : state_(state) {}

  CdmIface* cdm = nullptr;

  int version() const override { return CdmIface::kVersion; }
  void* host_ptr() override { return static_cast<HostIface*>(this); }
  void initialize() override { cdm->Initialize(false, false, false); }
  void set_server_certificate(uint32_t pid, const uint8_t* cert, uint32_t len) override {
    cdm->SetServerCertificate(pid, cert, len);
  }
  void create_session(uint32_t pid, InitDataType init_type, const uint8_t* data,
                      uint32_t len) override {
    cdm->CreateSessionAndGenerateRequest(pid, SessionType::kTemporary, init_type, data, len);
  }
  void update_session(uint32_t pid, const char* sid, uint32_t sid_len, const uint8_t* lic,
                      uint32_t len) override {
    cdm->UpdateSession(pid, sid, sid_len, lic, len);
  }
  void close_session(uint32_t pid, const char* sid, uint32_t sid_len) override {
    cdm->CloseSession(pid, sid, sid_len);
  }
  Status decrypt(const InputBuffer_2& in, DecryptedBlock* block) override {
    return cdm->Decrypt(in, block);
  }
  void timer_expired(void* ctx) override {
    if (cdm) cdm->TimerExpired(ctx);
  }
  void destroy_cdm() override {
    if (cdm) {
      cdm->Destroy();
      cdm = nullptr;
    }
  }

  // --- HostIface overrides ---
  Buffer* Allocate(uint32_t capacity) override { return new HeapBuffer(capacity); }
  void SetTimer(int64_t delay_ms, void* context) override {
    state_->timers.push_back({delay_ms, context});
  }
  Time GetCurrentWallTime() override {
    using namespace std::chrono;
    return duration<double>(system_clock::now().time_since_epoch()).count();
  }
  void OnInitialized(bool success) override {
    state_->initialized = true;
    state_->init_ok = success;
  }
  void OnResolveKeyStatusPromise(uint32_t, KeyStatusT) override { state_->resolved = true; }
  void OnResolveNewSessionPromise(uint32_t, const char* sid, uint32_t n) override {
    if (sid && n) {
      state_->last_new_session_id.assign(sid, n);
    } else {
      state_->last_new_session_id.clear();
    }
    state_->resolved = true;
  }
  void OnResolvePromise(uint32_t) override { state_->resolved = true; }
  void OnRejectPromise(uint32_t, Exception ex, uint32_t sys_code, const char* msg,
                       uint32_t n) override {
    state_->record_rejection(ex, sys_code, msg, n);
  }
  void OnSessionMessage(const char* sid, uint32_t sid_len, MessageType type, const char* msg,
                        uint32_t n) override {
    state_->record_message(sid, sid_len, type, msg, n);
  }
  void OnSessionKeysChange(const char* sid, uint32_t sid_len, bool, const KeyInfoT* keys,
                           uint32_t n) override {
    std::vector<uint32_t> statuses;
    statuses.reserve(n);
    for (uint32_t i = 0; i < n; ++i) {
      statuses.push_back(static_cast<uint32_t>(keys[i].status));
    }
    state_->record_keys_change(sid, sid_len, statuses.data(), n);
  }
  void OnExpirationChange(const char*, uint32_t, Time) override {}
  void OnSessionClosed(const char* sid, uint32_t sid_len) override {
    state_->record_closed(sid, sid_len);
  }
  void SendPlatformChallenge(const char*, uint32_t, const char*, uint32_t) override {}
  void EnableOutputProtection(uint32_t) override {}
  void QueryOutputProtectionStatus() override {}
  void OnDeferredInitializationDone(StreamType, Status) override {}
  FileIO* CreateFileIO(FileIOClient*) override { return nullptr; }
  void RequestStorageId(uint32_t) override {}

 protected:
  HostState* state_;
};

class Host10 final : public TypedHost<Host_10, ContentDecryptionModule_10, KeyStatus, KeyInformation> {
 public:
  using TypedHost::TypedHost;
};

class Host11 final : public TypedHost<Host_11, ContentDecryptionModule_11, KeyStatus, KeyInformation> {
 public:
  using TypedHost::TypedHost;
  void ReportMetrics(MetricName, uint64_t) override {}
};

class Host12 final
    : public TypedHost<Host_12, ContentDecryptionModule_12, KeyStatus_2, KeyInformation_2> {
 public:
  using TypedHost::TypedHost;
  void ReportMetrics(MetricName, uint64_t) override {}
};

HostState* g_state = nullptr;
CdmAdapter* g_adapter = nullptr;
LibHandle g_lib = nullptr;
bool g_module_initialized = false;

void fire_timers() {
  if (!g_state || !g_adapter) return;
  auto t = g_state->timers;
  g_state->timers.clear();
  for (auto& e : t) {
    g_adapter->timer_expired(e.second);
  }
}

void* GetHost(int version, void* /*user_data*/) {
  if (g_adapter && version == g_adapter->version()) {
    return g_adapter->host_ptr();
  }
  return nullptr;
}

bool emit(const uint8_t* src, size_t n, uint8_t** out, uint32_t* out_len) {
  *out_len = static_cast<uint32_t>(n);
  uint8_t* buf = static_cast<uint8_t*>(malloc(n ? n : 1));
  if (!buf) return false;
  if (n && src) memcpy(buf, src, n);
  *out = buf;
  return true;
}

void close_cdm() {
  if (g_adapter) {
    g_adapter->destroy_cdm();
    delete g_adapter;
    g_adapter = nullptr;
  }
  delete g_state;
  g_state = nullptr;
  if (g_lib) {
    if (g_module_initialized) {
      auto deinit = reinterpret_cast<void (*)()>(lib_sym(g_lib, "DeinitializeCdmModule"));
      if (deinit) deinit();
    }
    lib_close(g_lib);
    g_lib = nullptr;
  }
  g_module_initialized = false;
}

template <typename HostT, typename CdmT>
bool try_create_instance(
    void* (*create)(int, const char*, uint32_t, GetCdmHostFunc, void*),
    const char* key_system) {
  auto* host = new HostT(g_state);
  g_adapter = host;
  void* inst =
      create(CdmT::kVersion, key_system, static_cast<uint32_t>(strlen(key_system)), GetHost, nullptr);
  if (!inst) {
    g_adapter = nullptr;
    delete host;
    return false;
  }
  host->cdm = static_cast<CdmT*>(inst);
  return true;
}

}  // namespace

extern "C" {

// 0 = success. Probes CDM ABI v12 -> v11 -> v10.
int ch_open(const char* so_path) {
  close_cdm();
  g_lib = lib_open(so_path);
  if (!g_lib) return 1;
  auto init = reinterpret_cast<void (*)()>(lib_sym(g_lib, "InitializeCdmModule_4"));
  auto create = reinterpret_cast<void* (*)(int, const char*, uint32_t, GetCdmHostFunc, void*)>(
      lib_sym(g_lib, "CreateCdmInstance"));
  if (!init || !create) {
    close_cdm();
    return 2;
  }
  init();
  g_module_initialized = true;
  g_state = new HostState();
  const char* ks = "com.widevine.alpha";
  bool created = try_create_instance<Host12, ContentDecryptionModule_12>(create, ks) ||
                 try_create_instance<Host11, ContentDecryptionModule_11>(create, ks) ||
                 try_create_instance<Host10, ContentDecryptionModule_10>(create, ks);
  if (!created) {
    close_cdm();
    return 3;
  }
  g_adapter->initialize();
  for (int i = 0; i < 200 && !g_state->initialized; ++i) fire_timers();
  if (g_state->initialized && g_state->init_ok) return 0;
  close_cdm();
  return 4;
}

void ch_close() { close_cdm(); }

int ch_abi_version() { return g_adapter ? g_adapter->version() : 0; }

// Returns the last OnRejectPromise payload (valid until the next CDM call).
int ch_last_rejection(uint32_t* out_exception, uint32_t* out_system_code, uint8_t** out_msg,
                      uint32_t* out_msg_len) {
  if (!g_state || !g_state->last_rejection.set) return 0;
  if (out_exception) *out_exception = g_state->last_rejection.exception;
  if (out_system_code) *out_system_code = g_state->last_rejection.system_code;
  if (out_msg && out_msg_len) {
    const std::string& m = g_state->last_rejection.message;
    if (!emit(reinterpret_cast<const uint8_t*>(m.data()), m.size(), out_msg, out_msg_len)) {
      return -1;
    }
  }
  return 1;
}

// Standard W3C EME SetServerCertificate() for Widevine privacy mode.
int ch_set_server_certificate(const uint8_t* cert, uint32_t len) {
  if (!g_state || !g_adapter) return 10;
  g_state->resolved = false;
  g_state->clear_rejection();
  g_adapter->set_server_certificate(g_state->alloc_promise(), cert, len);
  for (int i = 0; i < 200 && !g_state->resolved && !g_state->last_rejection.set; ++i) {
    fire_timers();
  }
  if (g_state->last_rejection.set) return 61;
  return g_state->resolved ? 0 : 62;
}

// init_data_type: 0 = kCenc, 1 = kKeyIds, 2 = kWebM
int ch_create_session(uint32_t init_data_type, const uint8_t* init_data, uint32_t len,
                      uint8_t** out_sid, uint32_t* out_sid_len, uint8_t** out_challenge,
                      uint32_t* out_challenge_len, uint32_t* out_msg_type) {
  if (!g_state || !g_adapter) return 10;
  InitDataType idt = InitDataType::kCenc;
  switch (init_data_type) {
    case 0: idt = InitDataType::kCenc; break;
    case 1: idt = InitDataType::kKeyIds; break;
    case 2: idt = InitDataType::kWebM; break;
    default: return 15;
  }
  g_state->resolved = false;
  g_state->last_new_session_id.clear();
  g_state->clear_rejection();
  g_adapter->create_session(g_state->alloc_promise(), idt, init_data, len);
  for (int i = 0; i < 500 && !g_state->last_rejection.set; ++i) {
    if (!g_state->last_new_session_id.empty()) {
      auto it = g_state->sessions.find(g_state->last_new_session_id);
      if (it != g_state->sessions.end() && it->second.got_message) break;
    }
    fire_timers();
  }
  if (g_state->last_rejection.set) return 11;
  if (g_state->last_new_session_id.empty()) return 14;
  auto it = g_state->sessions.find(g_state->last_new_session_id);
  if (it == g_state->sessions.end() || !it->second.got_message) return 12;

  const std::string& sid = g_state->last_new_session_id;
  SessionState& st = it->second;
  if (out_msg_type) *out_msg_type = st.message_type;
  if (!emit(reinterpret_cast<const uint8_t*>(sid.data()), sid.size(), out_sid, out_sid_len)) {
    return 13;
  }
  if (!emit(st.challenge.data(), st.challenge.size(), out_challenge, out_challenge_len)) {
    free(*out_sid);
    *out_sid = nullptr;
    *out_sid_len = 0;
    return 13;
  }
  return 0;
}

int ch_update_session(const uint8_t* sid, uint32_t sid_len, const uint8_t* license, uint32_t len) {
  if (!g_state || !g_adapter) return 20;
  std::string key(reinterpret_cast<const char*>(sid), sid_len);
  SessionState& st = g_state->sessions[key];
  st.keys_changed = false;
  st.keys_usable = false;
  st.has_key_status = false;
  st.key_status = 0;
  g_state->clear_rejection();
  g_adapter->update_session(g_state->alloc_promise(), key.c_str(), sid_len, license, len);
  for (int i = 0; i < 500 && !st.keys_usable && !g_state->last_rejection.set; ++i) {
    fire_timers();
  }
  if (g_state->last_rejection.set) return 21;
  if (st.keys_usable) return 0;
  if (st.has_key_status) return 50 + static_cast<int>(st.key_status);
  return 22;
}

int ch_close_session(const uint8_t* sid, uint32_t sid_len) {
  if (!g_state || !g_adapter) return 40;
  std::string key(reinterpret_cast<const char*>(sid), sid_len);
  auto it = g_state->sessions.find(key);
  if (it != g_state->sessions.end()) {
    it->second.closed = false;
  }
  g_state->clear_rejection();
  g_adapter->close_session(g_state->alloc_promise(), key.c_str(), sid_len);
  for (int i = 0; i < 500 && !g_state->last_rejection.set; ++i) {
    auto cur = g_state->sessions.find(key);
    if (cur != g_state->sessions.end() && cur->second.closed) break;
    fire_timers();
  }
  if (g_state->last_rejection.set) return 41;
  auto cur = g_state->sessions.find(key);
  bool closed = (cur != g_state->sessions.end() && cur->second.closed);
  if (cur != g_state->sessions.end()) {
    g_state->sessions.erase(cur);
  }
  return closed ? 0 : 42;
}

// scheme: 0 = kCenc, 1 = kCbcs (uses crypt_byte_block / skip_byte_block)
int ch_decrypt(const uint8_t* data, uint32_t data_size, const uint8_t* key_id,
               uint32_t key_id_size, const uint8_t* iv, uint32_t iv_size,
               uint32_t encryption_scheme, uint32_t crypt_byte_block, uint32_t skip_byte_block,
               const uint32_t* subs, uint32_t num_subs, uint8_t** out, uint32_t* out_len) {
  if (!g_state || !g_adapter) return 30;
  std::vector<SubsampleEntry> subsamples;
  subsamples.reserve(num_subs);
  for (uint32_t i = 0; i < num_subs; ++i) {
    SubsampleEntry e;
    e.clear_bytes = subs[i * 2];
    e.cipher_bytes = subs[i * 2 + 1];
    subsamples.push_back(e);
  }
  InputBuffer_2 in;
  memset(&in, 0, sizeof(in));
  in.data = data;
  in.data_size = data_size;
  if (encryption_scheme == 1) {
    in.encryption_scheme = EncryptionScheme::kCbcs;
    in.pattern.crypt_byte_block = crypt_byte_block;
    in.pattern.skip_byte_block = skip_byte_block;
  } else {
    in.encryption_scheme = EncryptionScheme::kCenc;
  }
  in.key_id = key_id;
  in.key_id_size = key_id_size;
  in.iv = iv;
  in.iv_size = iv_size;
  in.subsamples = subsamples.empty() ? nullptr : subsamples.data();
  in.num_subsamples = num_subs;

  class Block : public DecryptedBlock {
   public:
    Buffer* buf = nullptr;
    int64_t ts = 0;
    void SetDecryptedBuffer(Buffer* b) override { buf = b; }
    Buffer* DecryptedBuffer() override { return buf; }
    void SetTimestamp(int64_t t) override { ts = t; }
    int64_t Timestamp() const override { return ts; }
  } block;

  Status s = g_adapter->decrypt(in, &block);
  if (s != Status::kSuccess) return 31 + static_cast<int>(s);
  Buffer* b = block.DecryptedBuffer();
  if (!b) return 40;
  bool ok = emit(b->Data(), b->Size(), out, out_len);
  b->Destroy();
  return ok ? 0 : 41;
}

void ch_free(uint8_t* p) { free(p); }

}  // extern "C"
