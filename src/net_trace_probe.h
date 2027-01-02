#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include "plugin_log.h"

#ifndef ENABLE_NET_TRACE
#define ENABLE_NET_TRACE ENABLE_SDK_DIAG
#endif

namespace net_trace {

void install();
void check_event_hooks();
void check_il2cpp_hooks();

namespace detail {

inline constexpr uint16_t kTargetPort     = 9036u;
inline constexpr size_t   kMinTraceLen    = 100u;
inline constexpr size_t   kMarkLen852     = 852u;
inline constexpr size_t   kMarkLen100     = 100u;
inline constexpr int      kMaxStackFrames = 24;
inline constexpr size_t   kHexDumpBytes   = 64u;
inline constexpr size_t   kMaxBtChunkLen  = 760u;
inline constexpr uint32_t kMaxGlobalLogs  = 600u;
inline constexpr uint32_t kBurstFreeCount = 24u;
inline constexpr uint64_t kOtherThrottleNs = 50000000ULL; // 50ms for non-852/non-100 >=100 packets

inline constexpr uint8_t  kRpcMainLogReport        = 0x17u;
inline constexpr uint16_t kRpcSubLogReport         = 0x0001u;
inline constexpr uint32_t kMaxRpcEnqLogs           = 600u;
inline constexpr uint32_t kMaxRpcRespLogs          = 400u;
inline constexpr uint32_t kMaxRpcTelFullLogs       = 3u;
inline constexpr uint32_t kRpcTelSummaryEvery      = 20u;
inline constexpr uint32_t kMaxTcpEnqLogs           = 200u;
inline constexpr uint32_t kMaxUdpConnLogs          = 64u;
inline constexpr uint32_t kMaxUdpEnqLogs           = 500u;
inline constexpr uint32_t kMaxUdpRecvLogs          = 300u;
inline constexpr uint32_t kUdpRecvShortBytes       = 32u;
inline constexpr uint32_t kUdpRecvShortBurst       = 16u;
inline constexpr uint64_t kUdpRecvShortIntervalNs  = 250000000ULL; // 250ms for <=32B UDP heartbeat/frame-sync

inline bool is_rpc_log_report(uint8_t mainCmd, uint16_t subCmd) {
    return mainCmd == kRpcMainLogReport && subCmd == kRpcSubLogReport;
}

enum class RpcLogAction {
    Skip = 0,
    FullDetail = 1,
    TelemetrySummary = 2
};

struct RpcFilterState {
    std::atomic<uint32_t> enq_seq{0};
    std::atomic<uint32_t> emitted{0};
    std::atomic<uint32_t> tel_hits{0};

    RpcLogAction decide(uint8_t mainCmd, uint16_t subCmd, uint32_t* outSeq, uint32_t* outTelCount) {
        uint32_t seq = enq_seq.fetch_add(1, std::memory_order_relaxed) + 1u;
        if (outSeq) *outSeq = seq;
        if (is_rpc_log_report(mainCmd, subCmd)) {
            uint32_t th = tel_hits.fetch_add(1, std::memory_order_relaxed) + 1u;
            if (outTelCount) *outTelCount = th;
            if (th <= kMaxRpcTelFullLogs) {
                return RpcLogAction::FullDetail; // does not consume kMaxRpcEnqLogs business quota
            }
            if (th == (kMaxRpcTelFullLogs + 1u) || (th % kRpcTelSummaryEvery) == 0u) {
                return RpcLogAction::TelemetrySummary;
            }
            return RpcLogAction::Skip;
        }
        if (outTelCount) *outTelCount = 0u;
        if (emitted.load(std::memory_order_relaxed) >= kMaxRpcEnqLogs) {
            return RpcLogAction::Skip;
        }
        uint32_t em = emitted.fetch_add(1, std::memory_order_relaxed) + 1u;
        if (em > kMaxRpcEnqLogs) {
            return RpcLogAction::Skip;
        }
        return RpcLogAction::FullDetail;
    }
};

struct UdpRecvLimiter {
    std::atomic<uint32_t> seq{0};
    std::atomic<uint32_t> emitted{0};
    std::atomic<uint32_t> short_hits{0};
    std::atomic<uint32_t> short_skipped{0};
    std::atomic<uint64_t> last_short_ns{0};

    bool try_acquire(int32_t msgLen, uint64_t now_ns, uint32_t* out_seq, uint32_t* out_short_skipped) {
        if (msgLen <= 0) return false;
        if (emitted.load(std::memory_order_relaxed) >= kMaxUdpRecvLogs) {
            return false;
        }
        if (static_cast<uint32_t>(msgLen) <= kUdpRecvShortBytes) {
            uint32_t sh = short_hits.fetch_add(1, std::memory_order_relaxed) + 1u;
            if (sh > kUdpRecvShortBurst) {
                uint64_t prev = last_short_ns.load(std::memory_order_relaxed);
                if (now_ns > prev && (now_ns - prev) < kUdpRecvShortIntervalNs) {
                    short_skipped.fetch_add(1, std::memory_order_relaxed);
                    return false;
                }
                if (!last_short_ns.compare_exchange_strong(prev, now_ns, std::memory_order_relaxed)) {
                    short_skipped.fetch_add(1, std::memory_order_relaxed);
                    return false;
                }
            } else {
                last_short_ns.store(now_ns, std::memory_order_relaxed);
            }
        }
        uint32_t em = emitted.fetch_add(1, std::memory_order_relaxed) + 1u;
        if (em > kMaxUdpRecvLogs) {
            return false;
        }
        uint32_t s = seq.fetch_add(1, std::memory_order_relaxed) + 1u;
        if (out_seq) *out_seq = s;
        if (out_short_skipped) *out_short_skipped = short_skipped.load(std::memory_order_relaxed);
        return true;
    }
};

inline size_t rpc_wire_est(size_t raw_len) {
    // UnityFramework @ 0x26dc74 + 0x24d6e0 + 0x26de34:
    // padded = ((raw_len + 11 + 15) & ~15) = ((raw_len + 26) & ~15)
    // wire   = padded + 16(IV) + 4(wire_hdr) = padded + 20
    return ((raw_len + 26u) & ~static_cast<size_t>(15u)) + 20u;
}

inline void format_ascii_preview(const void* data, size_t len, size_t maxBytes, char* out, size_t outCap) {
    if (!out || outCap == 0) return;
    out[0] = '\0';
    if (!data || len == 0 || maxBytes == 0 || outCap < 2) return;
    const auto* bytes = static_cast<const uint8_t*>(data);
    size_t n = (len < maxBytes) ? len : maxBytes;
    size_t pos = 0;
    bool prevDot = false;
    for (size_t i = 0; i < n && (pos + 1) < outCap; ++i) {
        uint8_t b = bytes[i];
        if (b >= 0x20u && b <= 0x7eu) {
            char c = static_cast<char>(b);
            if (c == '"' || c == '\\') c = '\'';
            out[pos++] = c;
            prevDot = false;
        } else if (!prevDot && pos > 0) {
            out[pos++] = '.';
            prevDot = true;
        }
    }
    while (pos > 0 && out[pos - 1] == '.') --pos;
    out[pos] = '\0';
}

inline bool should_trace_candidate(int fd, const void* buf, size_t len, bool is_fd_write) {
    if (fd < 0 || !buf || len < kMinTraceLen) {
        return false;
    }
    if (is_fd_write && fd <= 2) {
        return false;
    }
    return true;
}

inline bool is_priority_len(size_t len) {
    return len == kMarkLen852 || len == kMarkLen100;
}

inline const char* len_priority_tag(size_t len) {
    if (len == kMarkLen852) return "LEN852";
    if (len == kMarkLen100) return "LEN100";
    return "GE100";
}

inline void format_hex_prefix(const void* data, size_t len, size_t maxBytes, char* out, size_t outCap) {
    if (!out || outCap == 0) return;
    out[0] = '\0';
    if (!data || len == 0 || maxBytes == 0 || outCap < 3) return;
    static constexpr char kHex[] = "0123456789abcdef";
    const auto* bytes = static_cast<const uint8_t*>(data);
    size_t n = (len < maxBytes) ? len : maxBytes;
    size_t pos = 0;
    for (size_t i = 0; i < n && (pos + 2) < outCap; ++i) {
        uint8_t b = bytes[i];
        out[pos++] = kHex[(b >> 4) & 0x0fu];
        out[pos++] = kHex[b & 0x0fu];
    }
    out[pos] = '\0';
}

struct RateLimiter {
    std::atomic<uint32_t> total_emitted{0};
    std::atomic<uint32_t> non_prio_hits{0};
    std::atomic<uint64_t> last_non_prio_ns{0};

    bool try_acquire(size_t len, uint64_t now_ns, uint32_t* out_seq) {
        uint32_t cur_total = total_emitted.load(std::memory_order_relaxed);
        if (cur_total >= kMaxGlobalLogs) {
            return false;
        }
        if (!is_priority_len(len)) {
            uint32_t np = non_prio_hits.fetch_add(1, std::memory_order_relaxed) + 1u;
            if (np > kBurstFreeCount) {
                uint64_t prev = last_non_prio_ns.load(std::memory_order_relaxed);
                if (now_ns > prev && (now_ns - prev) < kOtherThrottleNs) {
                    return false;
                }
                if (!last_non_prio_ns.compare_exchange_strong(prev, now_ns, std::memory_order_relaxed)) {
                    return false;
                }
            } else {
                last_non_prio_ns.store(now_ns, std::memory_order_relaxed);
            }
        }
        uint32_t seq = total_emitted.fetch_add(1, std::memory_order_relaxed) + 1u;
        if (seq > kMaxGlobalLogs) {
            return false;
        }
        if (out_seq) *out_seq = seq;
        return true;
    }
};

struct BtChunkState {
    char   buf[kMaxBtChunkLen + 1];
    size_t len;
    int    part;
};

template <typename EmitFn>
inline void chunk_and_emit_frames(const char* const* frames, int count, EmitFn&& emit) {
    if (!frames || count <= 0) return;
    BtChunkState st{};
    st.buf[0] = '\0';
    st.len = 0;
    st.part = 0;

    auto flush = [&]() {
        if (st.len == 0) return;
        st.part++;
        emit(st.part, st.buf);
        st.buf[0] = '\0';
        st.len = 0;
    };

    for (int i = 0; i < count; ++i) {
        const char* item = frames[i];
        if (!item || !item[0]) continue;
        size_t itemLen = std::strlen(item);
        size_t sepLen = (st.len > 0) ? 4u : 0u; // " <- "
        if (st.len > 0 && (st.len + sepLen + itemLen) > kMaxBtChunkLen) {
            flush();
            sepLen = 0u;
        }
        if (itemLen > kMaxBtChunkLen) {
            if (st.len > 0) flush();
            std::memcpy(st.buf, item, kMaxBtChunkLen);
            st.buf[kMaxBtChunkLen] = '\0';
            st.len = kMaxBtChunkLen;
            flush();
            continue;
        }
        if (sepLen > 0) {
            std::memcpy(st.buf + st.len, " <- ", 4u);
            st.len += 4u;
        }
        std::memcpy(st.buf + st.len, item, itemLen);
        st.len += itemLen;
        st.buf[st.len] = '\0';
    }
    flush();
}

} // namespace detail

} // namespace net_trace
