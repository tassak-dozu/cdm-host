// CI-only C++ ABI verification harness for cdm-host's pure-Rust vtable layer.
// Never compiled for crate consumers.
//
// Compile & run (Linux/macOS):
//   c++ -std=c++14 -Ivendor tests/abi/check_abi.cc -o /tmp/check_abi && /tmp/check_abi
// Compile & run (Windows MSVC):
//   cl /std:c++14 /EHsc /Ivendor tests/abi/check_abi.cc /Fe:%TEMP%\check_abi.exe && %TEMP%\check_abi.exe

#include "content_decryption_module.h"

#include <cassert>
#include <cstddef>
#include <cstdint>
#include <cstdio>

using namespace cdm;

namespace {

static_assert(sizeof(void*) == 8, "check_abi.cc targets 64-bit platforms");
static_assert(sizeof(bool) == 1, "bool size");
static_assert(sizeof(Pattern) == 8, "Pattern size");
static_assert(sizeof(SubsampleEntry) == 8, "SubsampleEntry size");
static_assert(sizeof(Policy) == 4, "Policy size");
static_assert(sizeof(KeyInformation) == 24, "KeyInformation size");
static_assert(sizeof(KeyInformation_2) == 24, "KeyInformation_2 size");
static_assert(offsetof(KeyInformation, key_id) == 0, "ki.key_id");
static_assert(offsetof(KeyInformation, key_id_size) == 8, "ki.key_id_size");
static_assert(offsetof(KeyInformation, status) == 12, "ki.status");
static_assert(offsetof(KeyInformation, system_code) == 16, "ki.system_code");
static_assert(offsetof(KeyInformation_2, key_id) == 0, "ki2.key_id");
static_assert(offsetof(KeyInformation_2, key_id_size) == 8, "ki2.key_id_size");
static_assert(offsetof(KeyInformation_2, status) == 12, "ki2.status");
static_assert(offsetof(KeyInformation_2, system_code) == 16, "ki2.system_code");
static_assert(sizeof(InputBuffer_2) == 80, "InputBuffer_2 size");
static_assert(offsetof(InputBuffer_2, data) == 0, "ib.data");
static_assert(offsetof(InputBuffer_2, data_size) == 8, "ib.data_size");
static_assert(offsetof(InputBuffer_2, encryption_scheme) == 12, "ib.encryption_scheme");
static_assert(offsetof(InputBuffer_2, key_id) == 16, "ib.key_id");
static_assert(offsetof(InputBuffer_2, key_id_size) == 24, "ib.key_id_size");
static_assert(offsetof(InputBuffer_2, iv) == 32, "ib.iv");
static_assert(offsetof(InputBuffer_2, iv_size) == 40, "ib.iv_size");
static_assert(offsetof(InputBuffer_2, subsamples) == 48, "ib.subsamples");
static_assert(offsetof(InputBuffer_2, num_subsamples) == 56, "ib.num_subsamples");
static_assert(offsetof(InputBuffer_2, pattern) == 64, "ib.pattern");
static_assert(offsetof(InputBuffer_2, timestamp) == 72, "ib.timestamp");

static_assert(static_cast<uint32_t>(EncryptionScheme::kCenc) == 1, "kCenc");
static_assert(static_cast<uint32_t>(EncryptionScheme::kCbcs) == 2, "kCbcs");
static_assert(static_cast<uint32_t>(SessionType::kTemporary) == 0, "kTemporary");
static_assert(static_cast<uint32_t>(InitDataType::kCenc) == 0, "kCenc idt");
static_assert(static_cast<uint32_t>(InitDataType::kKeyIds) == 1, "kKeyIds idt");
static_assert(static_cast<uint32_t>(InitDataType::kWebM) == 2, "kWebM idt");

int g_slot = -1;

class BufferProbe final : public Buffer {
 public:
  void Destroy() override { g_slot = 0; }
  uint32_t Capacity() const override { g_slot = 1; return 0; }
  uint8_t* Data() override { g_slot = 2; return nullptr; }
  void SetSize(uint32_t) override { g_slot = 3; }
  uint32_t Size() const override { g_slot = 4; return 0; }
};

class BlockProbe final : public DecryptedBlock {
 public:
  void SetDecryptedBuffer(Buffer*) override { g_slot = 0; }
  Buffer* DecryptedBuffer() override { g_slot = 1; return nullptr; }
  void SetTimestamp(int64_t) override { g_slot = 2; }
  int64_t Timestamp() const override { g_slot = 3; return 0; }
};

template <typename Base, typename KeyStatusT, typename KeyInfoT>
class HostProbeBase : public Base {
 public:
  Buffer* Allocate(uint32_t) override { g_slot = 0; return nullptr; }
  void SetTimer(int64_t, void*) override { g_slot = 1; }
  Time GetCurrentWallTime() override { g_slot = 2; return 0.0; }
  void OnInitialized(bool) override { g_slot = 3; }
  void OnResolveKeyStatusPromise(uint32_t, KeyStatusT) override { g_slot = 4; }
  void OnResolveNewSessionPromise(uint32_t, const char*, uint32_t) override { g_slot = 5; }
  void OnResolvePromise(uint32_t) override { g_slot = 6; }
  void OnRejectPromise(uint32_t, Exception, uint32_t, const char*, uint32_t) override { g_slot = 7; }
  void OnSessionMessage(const char*, uint32_t, MessageType, const char*, uint32_t) override { g_slot = 8; }
  void OnSessionKeysChange(const char*, uint32_t, bool, const KeyInfoT*, uint32_t) override { g_slot = 9; }
  void OnExpirationChange(const char*, uint32_t, Time) override { g_slot = 10; }
  void OnSessionClosed(const char*, uint32_t) override { g_slot = 11; }
  void SendPlatformChallenge(const char*, uint32_t, const char*, uint32_t) override { g_slot = 12; }
  void EnableOutputProtection(uint32_t) override { g_slot = 13; }
  void QueryOutputProtectionStatus() override { g_slot = 14; }
  void OnDeferredInitializationDone(StreamType, Status) override { g_slot = 15; }
  FileIO* CreateFileIO(FileIOClient*) override { g_slot = 16; return nullptr; }
  void RequestStorageId(uint32_t) override { g_slot = 17; }
};

class Host10Probe final : public HostProbeBase<Host_10, KeyStatus, KeyInformation> {};
class Host11Probe final : public HostProbeBase<Host_11, KeyStatus, KeyInformation> {
 public:
  void ReportMetrics(MetricName, uint64_t) override { g_slot = 18; }
};
class Host12Probe final : public HostProbeBase<Host_12, KeyStatus_2, KeyInformation_2> {
 public:
  void ReportMetrics(MetricName, uint64_t) override { g_slot = 18; }
};

template <typename Base, typename AudioCfg, typename VideoCfg, typename VideoFrameT>
class CdmProbe final : public Base {
 public:
  void Initialize(bool, bool, bool) override { g_slot = 0; }
  void GetStatusForPolicy(uint32_t, const Policy&) override { g_slot = 1; }
  void SetServerCertificate(uint32_t, const uint8_t*, uint32_t) override { g_slot = 2; }
  void CreateSessionAndGenerateRequest(uint32_t, SessionType, InitDataType, const uint8_t*, uint32_t) override { g_slot = 3; }
  void LoadSession(uint32_t, SessionType, const char*, uint32_t) override { g_slot = 4; }
  void UpdateSession(uint32_t, const char*, uint32_t, const uint8_t*, uint32_t) override { g_slot = 5; }
  void CloseSession(uint32_t, const char*, uint32_t) override { g_slot = 6; }
  void RemoveSession(uint32_t, const char*, uint32_t) override { g_slot = 7; }
  void TimerExpired(void*) override { g_slot = 8; }
  Status Decrypt(const InputBuffer_2&, DecryptedBlock*) override { g_slot = 9; return kSuccess; }
  Status InitializeAudioDecoder(const AudioCfg&) override { g_slot = 10; return kSuccess; }
  Status InitializeVideoDecoder(const VideoCfg&) override { g_slot = 11; return kSuccess; }
  void DeinitializeDecoder(StreamType) override { g_slot = 12; }
  void ResetDecoder(StreamType) override { g_slot = 13; }
  Status DecryptAndDecodeFrame(const InputBuffer_2&, VideoFrameT*) override { g_slot = 14; return kSuccess; }
  Status DecryptAndDecodeSamples(const InputBuffer_2&, AudioFrames*) override { g_slot = 15; return kSuccess; }
  void OnPlatformChallengeResponse(const PlatformChallengeResponse&) override { g_slot = 16; }
  void OnQueryOutputProtectionStatus(QueryResult, uint32_t, uint32_t) override { g_slot = 17; }
  void OnStorageId(uint32_t, const uint8_t*, uint32_t) override { g_slot = 18; }
  void Destroy() override { g_slot = 19; }
};

void** vtbl_of(void* obj) { return *reinterpret_cast<void***>(obj); }

template <typename Fn, typename... Args>
void check_typed(void* obj, int slot, Args... args) {
  g_slot = -1;
  auto fn = reinterpret_cast<Fn>(vtbl_of(obj)[slot]);
  fn(obj, args...);
  assert(g_slot == slot);
}

void check_host_common(void* h) {
  check_typed<void* (*)(void*, uint32_t)>(h, 0, 16u);
  check_typed<void (*)(void*, int64_t, void*)>(h, 1, int64_t{0}, nullptr);
  check_typed<double (*)(void*)>(h, 2);
  check_typed<void (*)(void*, bool)>(h, 3, true);
  check_typed<void (*)(void*, uint32_t, uint32_t)>(h, 4, 1u, 0u);
  check_typed<void (*)(void*, uint32_t, const char*, uint32_t)>(h, 5, 1u, nullptr, 0u);
  check_typed<void (*)(void*, uint32_t)>(h, 6, 1u);
  check_typed<void (*)(void*, uint32_t, uint32_t, uint32_t, const char*, uint32_t)>(
      h, 7, 1u, 0u, 0u, nullptr, 0u);
  check_typed<void (*)(void*, const char*, uint32_t, uint32_t, const char*, uint32_t)>(
      h, 8, nullptr, 0u, 0u, nullptr, 0u);
  check_typed<void (*)(void*, const char*, uint32_t, bool, const void*, uint32_t)>(
      h, 9, nullptr, 0u, false, nullptr, 0u);
  check_typed<void (*)(void*, const char*, uint32_t, double)>(h, 10, nullptr, 0u, 0.0);
  check_typed<void (*)(void*, const char*, uint32_t)>(h, 11, nullptr, 0u);
  check_typed<void (*)(void*, const char*, uint32_t, const char*, uint32_t)>(
      h, 12, nullptr, 0u, nullptr, 0u);
  check_typed<void (*)(void*, uint32_t)>(h, 13, 0u);
  check_typed<void (*)(void*)>(h, 14);
  check_typed<void (*)(void*, uint32_t, uint32_t)>(h, 15, 0u, 0u);
  check_typed<void* (*)(void*, void*)>(h, 16, nullptr);
  check_typed<void (*)(void*, uint32_t)>(h, 17, 0u);
}

void check_cdm_common(void* c) {
  Policy policy{kHdcpVersionNone};
  InputBuffer_2 ib{};
  check_typed<void (*)(void*, bool, bool, bool)>(c, 0, false, false, false);
  check_typed<void (*)(void*, uint32_t, const Policy*)>(c, 1, 1u, &policy);
  check_typed<void (*)(void*, uint32_t, const uint8_t*, uint32_t)>(c, 2, 1u, nullptr, 0u);
  check_typed<void (*)(void*, uint32_t, uint32_t, uint32_t, const uint8_t*, uint32_t)>(
      c, 3, 1u, 0u, 0u, nullptr, 0u);
  check_typed<void (*)(void*, uint32_t, uint32_t, const char*, uint32_t)>(
      c, 4, 1u, 0u, nullptr, 0u);
  check_typed<void (*)(void*, uint32_t, const char*, uint32_t, const uint8_t*, uint32_t)>(
      c, 5, 1u, nullptr, 0u, nullptr, 0u);
  check_typed<void (*)(void*, uint32_t, const char*, uint32_t)>(c, 6, 1u, nullptr, 0u);
  check_typed<void (*)(void*, uint32_t, const char*, uint32_t)>(c, 7, 1u, nullptr, 0u);
  check_typed<void (*)(void*, void*)>(c, 8, nullptr);
  check_typed<uint32_t (*)(void*, const InputBuffer_2*, void*)>(c, 9, &ib, nullptr);
  check_typed<void (*)(void*)>(c, 19);
}

}  // namespace

int main() {
  BufferProbe buf;
  check_typed<void (*)(void*)>(&buf, 0);
  check_typed<uint32_t (*)(const void*)>(&buf, 1);
  check_typed<uint8_t* (*)(void*)>(&buf, 2);
  check_typed<void (*)(void*, uint32_t)>(&buf, 3, 0u);
  check_typed<uint32_t (*)(const void*)>(&buf, 4);

  BlockProbe blk;
  check_typed<void (*)(void*, void*)>(&blk, 0, nullptr);
  check_typed<void* (*)(void*)>(&blk, 1);
  check_typed<void (*)(void*, int64_t)>(&blk, 2, int64_t{0});
  check_typed<int64_t (*)(const void*)>(&blk, 3);

  Host10Probe h10;
  check_host_common(&h10);

  Host11Probe h11;
  check_host_common(&h11);
  check_typed<void (*)(void*, uint32_t, uint64_t)>(&h11, 18, 0u, uint64_t{0});

  Host12Probe h12;
  check_host_common(&h12);
  check_typed<void (*)(void*, uint32_t, uint64_t)>(&h12, 18, 0u, uint64_t{0});

  CdmProbe<ContentDecryptionModule_10, AudioDecoderConfig_2, VideoDecoderConfig_2, VideoFrame> c10;
  check_cdm_common(&c10);
  CdmProbe<ContentDecryptionModule_11, AudioDecoderConfig_2, VideoDecoderConfig_2, VideoFrame> c11;
  check_cdm_common(&c11);
  CdmProbe<ContentDecryptionModule_12, AudioDecoderConfig_2, VideoDecoderConfig_3, VideoFrame_2> c12;
  check_cdm_common(&c12);

  std::puts("ABI check passed (64-bit layout + typed vtable slots verified).");
  return 0;
}
