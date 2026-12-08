#include <linux/bpf.h>
#include <linux/pkt_cls.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

/*
 * V6 WINDOWED BEHAVIORAL UDP CLASSIFIER (SHADOW / OBSERVATION ONLY)
 *
 * Identical classification logic to flow_classifier_v6.c, but:
 *   - NEVER modifies skb->mark
 *   - Returns TC_ACT_UNSPEC (-1) so existing tc filters (e.g. tx3-qos-v4
 *     at higher pref) continue running completely untouched.
 */

#define CLASS_UNKNOWN       0
#define CLASS_CANDIDATE     1
#define CLASS_REALTIME      2
#define CLASS_BULK          3
#define CLASS_VOICE         4

#define REASON_SUSTAINED    (1U << 0)
#define REASON_BIDIR        (1U << 1)
#define REASON_SMALL_UP     (1U << 2)
#define REASON_SMALL_DOWN   (1U << 3)
#define REASON_FAST_UP      (1U << 4)
#define REASON_FAST_DOWN    (1U << 5)
#define REASON_BULK_DOWN    (1U << 6)
#define REASON_TOO_FEW      (1U << 7)
#define REASON_EXCLUDED_PRT (1U << 8)
#define REASON_RATE_EXCEED  (1U << 9)
#define REASON_BULK_UP      (1U << 10)
#define REASON_HYSTERESIS   (1U << 11)

#define GAME_MARK_MAX_LEN   512U
#define VOICE_MARK_MAX_LEN  300U

#ifndef LAN_NET
#define LAN_NET  0xC0000200U
#endif
#ifndef LAN_MASK
#define LAN_MASK 0xFFFFFF00U
#endif

struct flow_key {
    __u32 client_ip;
    __u32 remote_ip;
    __u16 client_port;
    __u16 remote_port;
};

struct win_stats {
    __u32 up_pkts;
    __u32 up_bytes;
    __u32 up_small_300;
    __u32 up_small_512;
    __u32 up_large_1000;
    __u32 dn_pkts;
    __u32 dn_bytes;
    __u32 dn_small_300;
    __u32 dn_large_1000;
    __u32 _pad;
};

struct flow_state {
    struct win_stats cur;
    struct win_stats prev;

    __u64 total_up_pkts;
    __u64 total_dn_pkts;
    __u64 marked_pkts;
    __u64 skipped_large_pkts;

    __u64 first_seen_ns;
    __u64 last_seen_ns;
    __u64 win_start_ns;
    __u64 prev_win_dur_ns;

    __u32 classification;
    __u32 reasons;
    __u32 max_up_len;
    __u32 max_dn_len;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 8192);
    __type(key, struct flow_key);
    __type(value, struct flow_state);
} flow_states SEC(".maps");

static __always_inline int is_lan(__u32 host_ip)
{
    return (host_ip & LAN_MASK) == LAN_NET;
}

static __always_inline int is_excluded_port(__u16 port)
{
    return port == 443 || port == 53 || port == 123 || port == 853 || port == 5353;
}

static __always_inline void rotate_window(struct flow_state *s, __u64 now)
{
    if (s->win_start_ns == 0) {
        s->win_start_ns = now;
        return;
    }

    if (now <= s->win_start_ns)
        return;

    __u64 elapsed = now - s->win_start_ns;

    if (elapsed >= 6000000000ULL) {
        __builtin_memset(&s->prev, 0, sizeof(s->prev));
        __builtin_memset(&s->cur, 0, sizeof(s->cur));
        s->prev_win_dur_ns = 0;
        s->win_start_ns = now;
    } else if (elapsed >= 2000000000ULL) {
        s->prev = s->cur;
        s->prev_win_dur_ns = elapsed;
        __builtin_memset(&s->cur, 0, sizeof(s->cur));
        s->win_start_ns = now;
    }
}

static __always_inline void classify(struct flow_state *s, __u16 remote_port, __u64 now)
{
    __u32 prev_class = s->classification;
    __u32 reasons = 0;

    if (is_excluded_port(remote_port)) {
        s->classification = CLASS_UNKNOWN;
        s->reasons = REASON_EXCLUDED_PRT;
        return;
    }

    __u64 cur_dur_ns = (now > s->win_start_ns) ? (now - s->win_start_ns) : 0;
    __u64 dur_ns = cur_dur_ns + s->prev_win_dur_ns;
    __u64 age_ns = (now > s->first_seen_ns) ? (now - s->first_seen_ns) : 0;
    __u64 total_pkts = s->total_up_pkts + s->total_dn_pkts;

    if (total_pkts < 20 || age_ns < 2000000000ULL || dur_ns < 1000000000ULL) {
        s->classification = CLASS_UNKNOWN;
        s->reasons = REASON_TOO_FEW;
        return;
    }

    reasons |= REASON_SUSTAINED;

    __u64 w_up = (__u64)s->cur.up_pkts + (__u64)s->prev.up_pkts;
    __u64 w_dn = (__u64)s->cur.dn_pkts + (__u64)s->prev.dn_pkts;
    __u64 w_up_bytes = (__u64)s->cur.up_bytes + (__u64)s->prev.up_bytes;
    __u64 w_dn_bytes = (__u64)s->cur.dn_bytes + (__u64)s->prev.dn_bytes;
    __u64 w_up_300 = (__u64)s->cur.up_small_300 + (__u64)s->prev.up_small_300;
    __u64 w_up_512 = (__u64)s->cur.up_small_512 + (__u64)s->prev.up_small_512;
    __u64 w_up_1000 = (__u64)s->cur.up_large_1000 + (__u64)s->prev.up_large_1000;
    __u64 w_dn_300 = (__u64)s->cur.dn_small_300 + (__u64)s->prev.dn_small_300;
    __u64 w_dn_1000 = (__u64)s->cur.dn_large_1000 + (__u64)s->prev.dn_large_1000;

    __u64 dur_ms = dur_ns / 1000000ULL;
    if (dur_ms == 0)
        dur_ms = 1;

    __u64 up_p10s = (w_up * 10000ULL) / dur_ms;
    __u64 dn_p10s = (w_dn * 10000ULL) / dur_ms;
    __u64 up_bps = (w_up_bytes * 1000ULL) / dur_ms;

    if (w_up >= 8 && w_dn >= 6)
        reasons |= REASON_BIDIR;

    if (w_up && w_up_512 * 100 >= w_up * 75)
        reasons |= REASON_SMALL_UP;

    if (w_dn && w_dn_300 * 100 >= w_dn * 80)
        reasons |= REASON_SMALL_DOWN;

    if (up_p10s >= 80)
        reasons |= REASON_FAST_UP;

    if (dn_p10s >= 40)
        reasons |= REASON_FAST_DOWN;

    if (w_up >= 10 && w_up_1000 * 100 > w_up * 2) {
        s->classification = CLASS_BULK;
        s->reasons = reasons | REASON_BULK_UP;
        return;
    }

    if (up_bps > 35000ULL) {
        s->classification = CLASS_BULK;
        s->reasons = reasons | REASON_RATE_EXCEED;
        return;
    }

    if (w_dn >= 20 &&
        ((w_dn_1000 * 100 >= w_dn * 40 && w_dn * 2 > w_up * 3) ||
         (w_dn_1000 * 100 >= w_dn * 65) ||
         (w_dn_bytes > w_dn * 750ULL && w_dn * 2 > w_up * 3))) {
        s->classification = CLASS_BULK;
        s->reasons = reasons | REASON_BULK_DOWN;
        return;
    }

    int symmetric = (w_dn * 2 <= w_up * 5) && (w_up * 2 <= w_dn * 5);

    if (symmetric &&
        w_up >= 12 && w_dn >= 12 &&
        up_p10s >= 100 && dn_p10s >= 100 &&
        up_bps <= 14000ULL &&
        w_up_300 * 100 >= w_up * 85 &&
        w_dn_300 * 100 >= w_dn * 85 &&
        w_up_1000 * 100 <= w_up * 1 &&
        w_dn_1000 * 100 <= w_dn * 2) {
        s->classification = CLASS_VOICE;
        s->reasons = reasons;
        return;
    }

    if (symmetric &&
        (reasons & REASON_BIDIR) &&
        (reasons & REASON_SMALL_UP) &&
        (reasons & REASON_FAST_UP) &&
        (reasons & REASON_FAST_DOWN)) {
        s->classification = CLASS_REALTIME;
        s->reasons = reasons;
        return;
    }

    if ((prev_class == CLASS_REALTIME || prev_class == CLASS_VOICE) &&
        symmetric &&
        w_up >= 6 && w_dn >= 4 &&
        up_p10s >= 40 &&
        (reasons & REASON_SMALL_UP)) {
        s->classification = CLASS_REALTIME;
        s->reasons = reasons | REASON_HYSTERESIS;
        return;
    }

    if ((reasons & REASON_BIDIR) && (reasons & REASON_SMALL_UP)) {
        s->classification = CLASS_CANDIDATE;
    } else {
        s->classification = CLASS_UNKNOWN;
    }

    s->reasons = reasons;
}

SEC("classifier")
int classify_udp_v6_shadow(struct __sk_buff *skb)
{
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

    struct ethhdr *eth = data;
    struct iphdr *ip;
    struct udphdr *udp;

    struct flow_key key = {};
    struct flow_state zero = {};
    struct flow_state *state;

    __u32 ihl;
    __u32 src;
    __u32 dst;
    __u32 pkt_len;
    __u64 now;
    int upstream;

    if ((void *)(eth + 1) > data_end)
        return TC_ACT_UNSPEC;

    if (eth->h_proto != bpf_htons(ETH_P_IP))
        return TC_ACT_UNSPEC;

    ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        return TC_ACT_UNSPEC;

    if (ip->protocol != IPPROTO_UDP)
        return TC_ACT_UNSPEC;

    ihl = ip->ihl * 4;
    if (ihl < sizeof(*ip))
        return TC_ACT_UNSPEC;

    udp = (void *)ip + ihl;
    if ((void *)(udp + 1) > data_end)
        return TC_ACT_UNSPEC;

    src = bpf_ntohl(ip->saddr);
    dst = bpf_ntohl(ip->daddr);

    if (is_lan(src) && !is_lan(dst)) {
        key.client_ip = src;
        key.remote_ip = dst;
        key.client_port = bpf_ntohs(udp->source);
        key.remote_port = bpf_ntohs(udp->dest);
        upstream = 1;
    } else if (!is_lan(src) && is_lan(dst)) {
        key.client_ip = dst;
        key.remote_ip = src;
        key.client_port = bpf_ntohs(udp->dest);
        key.remote_port = bpf_ntohs(udp->source);
        upstream = 0;
    } else {
        return TC_ACT_UNSPEC;
    }

    now = bpf_ktime_get_ns();
    pkt_len = skb->len;

    __u32 segs = skb->gso_segs;
    __u32 wire_len = pkt_len;
    if (segs > 1 && segs <= 64) {
        wire_len = pkt_len / segs;
    } else {
        segs = 1;
    }

    state = bpf_map_lookup_elem(&flow_states, &key);
    if (!state) {
        zero.first_seen_ns = now;
        zero.last_seen_ns = now;
        zero.win_start_ns = now;
        bpf_map_update_elem(&flow_states, &key, &zero, BPF_NOEXIST);
        state = bpf_map_lookup_elem(&flow_states, &key);
        if (!state)
            return TC_ACT_UNSPEC;
    }

    rotate_window(state, now);

    if (upstream) {
        state->total_up_pkts += segs;
        state->cur.up_pkts += segs;
        state->cur.up_bytes += pkt_len;
        if (wire_len <= 300)
            state->cur.up_small_300 += segs;
        if (wire_len <= 512)
            state->cur.up_small_512 += segs;
        if (wire_len >= 1000)
            state->cur.up_large_1000 += segs;
        if (wire_len > state->max_up_len)
            state->max_up_len = wire_len;
    } else {
        state->total_dn_pkts += segs;
        state->cur.dn_pkts += segs;
        state->cur.dn_bytes += pkt_len;
        if (wire_len <= 300)
            state->cur.dn_small_300 += segs;
        if (wire_len >= 1000)
            state->cur.dn_large_1000 += segs;
        if (wire_len > state->max_dn_len)
            state->max_dn_len = wire_len;
    }

    state->last_seen_ns = now;

    classify(state, key.remote_port, now);

    /* Shadow accounting: count what WOULD be marked vs skipped, without touching skb->mark */
    if (upstream) {
        if (state->classification == CLASS_REALTIME) {
            if (wire_len <= GAME_MARK_MAX_LEN)
                state->marked_pkts += segs;
            else
                state->skipped_large_pkts += segs;
        } else if (state->classification == CLASS_VOICE) {
            if (wire_len <= VOICE_MARK_MAX_LEN)
                state->marked_pkts += segs;
            else
                state->skipped_large_pkts += segs;
        }
    }

    return TC_ACT_UNSPEC;
}

char LICENSE[] SEC("license") = "GPL";
