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
inline constexpr uint32_t kMaxUdpOptLogs           = 240u;
inline constexpr uint32_t kMaxUdpOptBurstLogs      = 16u;
inline constexpr uint32_t kMaxUdpOptCsLogs         = 2u;
inline constexpr uint64_t kUdpOptWindowNs          = 1000000000ULL; // 1s UdpSendOpt summary window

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

enum class UdpOptLogKind : uint8_t {
    None = 0,
    BurstOp = 1,
    Summary1s = 2
};

struct UdpOptEmitInfo {
    UdpOptLogKind kind = UdpOptLogKind::None;
    uint32_t emit_idx = 0;
    uint64_t total_calls = 0;
    uint64_t move_calls = 0;
    uint64_t feed_calls = 0;
    uint64_t break_calls = 0;
    uint64_t relife_calls = 0;
    uint64_t err_calls = 0;
    uint32_t win_total = 0;
    uint32_t win_feed = 0;
    uint32_t win_break = 0;
    uint32_t win_relife = 0;
    uint32_t win_err = 0;
    uint32_t peak_total_sec = 0;
    uint32_t peak_feed_sec = 0;
    int32_t  min_feed_dt_ms = -1;
    bool     capture_cs = false;
};

struct UdpOptTracker {
    static constexpr uint32_t kUnsetMinDt = 0xFFFFFFFFu;

    std::atomic<uint64_t> total_calls{0};
    std::atomic<uint64_t> move_calls{0};
    std::atomic<uint64_t> feed_calls{0};
    std::atomic<uint64_t> break_calls{0};
    std::atomic<uint64_t> relife_calls{0};
    std::atomic<uint64_t> err_calls{0};
    std::atomic<uint32_t> emitted{0};
    std::atomic<uint32_t> burst_hits{0};
    std::atomic<uint64_t> win_start_ns{0};
    std::atomic<uint32_t> win_total{0};
    std::atomic<uint32_t> win_feed{0};
    std::atomic<uint32_t> win_break{0};
    std::atomic<uint32_t> win_relife{0};
    std::atomic<uint32_t> win_err{0};
    std::atomic<uint32_t> peak_total_sec{0};
    std::atomic<uint32_t> peak_feed_sec{0};
    std::atomic<uint64_t> last_feed_ns{0};
    std::atomic<uint32_t> min_feed_dt_ms{kUnsetMinDt};

    static void update_max(std::atomic<uint32_t>& dst, uint32_t val) {
        uint32_t cur = dst.load(std::memory_order_relaxed);
        while (val > cur) {
            if (dst.compare_exchange_weak(cur, val, std::memory_order_relaxed)) {
                break;
            }
        }
    }

    bool try_take_emit_slot(uint32_t* outIdx) {
        uint32_t cur = emitted.load(std::memory_order_relaxed);
        while (cur < kMaxUdpOptLogs) {
            if (emitted.compare_exchange_weak(cur, cur + 1u, std::memory_order_relaxed)) {
                if (outIdx) *outIdx = cur + 1u;
                return true;
            }
        }
        return false;
    }

    UdpOptLogKind observe(uint8_t hasMove, uint8_t hasFeed, uint8_t hasBreak, uint8_t hasRelife,
                          int32_t ret, uint64_t now_ns, UdpOptEmitInfo* out) {
        uint64_t tot = total_calls.fetch_add(1, std::memory_order_relaxed) + 1u;
        uint64_t mv = (hasMove != 0)   ? (move_calls.fetch_add(1, std::memory_order_relaxed) + 1u)
                                       : move_calls.load(std::memory_order_relaxed);
        uint64_t fd = (hasFeed != 0)   ? (feed_calls.fetch_add(1, std::memory_order_relaxed) + 1u)
                                       : feed_calls.load(std::memory_order_relaxed);
        uint64_t br = (hasBreak != 0)  ? (break_calls.fetch_add(1, std::memory_order_relaxed) + 1u)
                                       : break_calls.load(std::memory_order_relaxed);
        uint64_t rl = (hasRelife != 0) ? (relife_calls.fetch_add(1, std::memory_order_relaxed) + 1u)
                                       : relife_calls.load(std::memory_order_relaxed);
        uint64_t er = (ret < 0)        ? (err_calls.fetch_add(1, std::memory_order_relaxed) + 1u)
                                       : err_calls.load(std::memory_order_relaxed);

        if (hasFeed != 0) {
            uint64_t prevFeed = last_feed_ns.exchange(now_ns, std::memory_order_relaxed);
            if (prevFeed != 0 && now_ns >= prevFeed) {
                uint64_t dtMs = (now_ns - prevFeed) / 1000000ULL;
                uint32_t dt32 = (dtMs >= kUnsetMinDt) ? (kUnsetMinDt - 1u) : static_cast<uint32_t>(dtMs);
                uint32_t curMin = min_feed_dt_ms.load(std::memory_order_relaxed);
                while (dt32 < curMin) {
                    if (min_feed_dt_ms.compare_exchange_weak(curMin, dt32, std::memory_order_relaxed)) {
                        break;
                    }
                }
            }
        }

        uint32_t curWinTot = win_total.fetch_add(1, std::memory_order_relaxed) + 1u;
        uint32_t curWinFd  = (hasFeed != 0)   ? (win_feed.fetch_add(1, std::memory_order_relaxed) + 1u)
                                              : win_feed.load(std::memory_order_relaxed);
        if (hasBreak != 0)  win_break.fetch_add(1, std::memory_order_relaxed);
        if (hasRelife != 0) win_relife.fetch_add(1, std::memory_order_relaxed);
        if (ret < 0)        win_err.fetch_add(1, std::memory_order_relaxed);

        update_max(peak_total_sec, curWinTot);
        update_max(peak_feed_sec, curWinFd);

        auto fill_common = [&](UdpOptEmitInfo* dst, UdpOptLogKind k, uint32_t idx) {
            if (!dst) return;
            dst->kind = k;
            dst->emit_idx = idx;
            dst->total_calls = tot;
            dst->move_calls = mv;
            dst->feed_calls = fd;
            dst->break_calls = br;
            dst->relife_calls = rl;
            dst->err_calls = er;
            dst->peak_total_sec = peak_total_sec.load(std::memory_order_relaxed);
            dst->peak_feed_sec = peak_feed_sec.load(std::memory_order_relaxed);
            uint32_t rawMin = min_feed_dt_ms.load(std::memory_order_relaxed);
            dst->min_feed_dt_ms = (rawMin == kUnsetMinDt) ? -1 : static_cast<int32_t>(rawMin);
        };

        uint64_t wstart = win_start_ns.load(std::memory_order_relaxed);
        if (wstart == 0) {
            win_start_ns.compare_exchange_strong(wstart, now_ns, std::memory_order_relaxed);
        } else if (now_ns > wstart && (now_ns - wstart) >= kUdpOptWindowNs) {
            uint64_t expected = wstart;
            if (win_start_ns.compare_exchange_strong(expected, now_ns, std::memory_order_acq_rel)) {
                uint32_t wt = win_total.exchange(0, std::memory_order_relaxed);
                uint32_t wf = win_feed.exchange(0, std::memory_order_relaxed);
                uint32_t wb = win_break.exchange(0, std::memory_order_relaxed);
                uint32_t wr = win_relife.exchange(0, std::memory_order_relaxed);
                uint32_t we = win_err.exchange(0, std::memory_order_relaxed);
                update_max(peak_total_sec, wt);
                update_max(peak_feed_sec, wf);
                uint32_t emitIdx = 0;
                if (try_take_emit_slot(&emitIdx)) {
                    if (out) {
                        *out = UdpOptEmitInfo{};
                        fill_common(out, UdpOptLogKind::Summary1s, emitIdx);
                        out->win_total = wt;
                        out->win_feed = wf;
                        out->win_break = wb;
                        out->win_relife = wr;
                        out->win_err = we;
                    }
                    return UdpOptLogKind::Summary1s;
                }
                return UdpOptLogKind::None;
            }
        }

        if (hasFeed != 0 || hasBreak != 0 || hasRelife != 0 || ret < 0) {
            uint32_t b = burst_hits.fetch_add(1, std::memory_order_relaxed) + 1u;
            if (b <= kMaxUdpOptBurstLogs) {
                uint32_t emitIdx = 0;
                if (try_take_emit_slot(&emitIdx)) {
                    if (out) {
                        *out = UdpOptEmitInfo{};
                        fill_common(out, UdpOptLogKind::BurstOp, emitIdx);
                        out->capture_cs = (b <= kMaxUdpOptCsLogs);
                    }
                    return UdpOptLogKind::BurstOp;
                }
            }
        }
        return UdpOptLogKind::None;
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
