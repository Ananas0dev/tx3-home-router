#include <linux/bpf.h>
#include <linux/pkt_cls.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

/*
 * V6 BEHAVIORAL UDP REALTIME CLASSIFIER (V4-PROVEN CORE + GRO AWARE)
 *
 * Designed for a shared 10 Mbps down / 450 Kbps up ADSL line with CAKE diffserv4:
 *   - Games (Overwatch, Rocket League, Fortnite, Genshin, Valorant, CS2, etc.)
 *     and Voice/Call audio (Zoom, Teams, Discord, WhatsApp, Meet) -> REALTIME (AF41)
 *   - Streaming/Web/QUIC (Twitch, YouTube, Netflix, TikTok on UDP 443) and
 *     heavy uploads/webcam video (>15% >=1000 B up) -> untouched (Best Effort,
 *     fairly shared across all household devices via CAKE dual-srchost/dual-dsthost)
 *   - GRO-aware (skb->gso_segs): measures real per-packet wire size so eth0
 *     rx-udp-gro-forwarding never turns game bursts into fake 2700-6000 B packets
 *   - Fast 500ms promotion (>=12 packets) to prevent game retransmit spirals
 *   - Marks all packets of a REALTIME flow together (no out-of-order tin splitting)
 *   - Sticky hysteresis: stays REALTIME unless flow turns into a bulk transfer
 */

#define CLASS_UNKNOWN       0
#define CLASS_CANDIDATE     1
#define CLASS_REALTIME      2
#define CLASS_BULK          3

#define V6_REALTIME_SKB_MARK 0x40000000U

#define REASON_SUSTAINED    (1U << 0)
#define REASON_BIDIR        (1U << 1)
#define REASON_SMALL_UP     (1U << 2)
#define REASON_FAST_UP      (1U << 3)
#define REASON_FAST_DOWN    (1U << 4)
#define REASON_BULK_DOWN    (1U << 5)
#define REASON_BULK_UP      (1U << 6)
#define REASON_TOO_FEW      (1U << 7)
#define REASON_EXCLUDED_PRT (1U << 8)
#define REASON_HYSTERESIS   (1U << 9)

/* 192.0.2.0/24 (documentation default), host byte order. */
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

struct dir_stats {
    __u64 packets;
    __u64 bytes;
    __u64 small_512;
    __u64 large_1000;
    __u64 first_ns;
    __u64 last_ns;
    __u32 max_len;
    __u32 _pad;
};

struct flow_state {
    struct dir_stats up;
    struct dir_stats down;

    __u64 first_seen_ns;
    __u64 last_seen_ns;

    __u32 classification;
    __u32 reasons;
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
    /* Exclude QUIC (Twitch/YouTube/Netflix/TikTok/Chrome) and DNS/NTP/mDNS */
    return port == 443 || port == 53 || port == 123 || port == 853 || port == 5353;
}

static __always_inline void update_dir(struct dir_stats *d,
                                       __u32 segs,
                                       __u32 total_bytes,
                                       __u32 wire_len,
                                       __u64 now)
{
    if (d->packets == 0)
        d->first_ns = now;

    d->packets += segs;
    d->bytes += total_bytes;

    if (wire_len <= 512)
        d->small_512 += segs;

    if (wire_len >= 1000)
        d->large_1000 += segs;

    if (wire_len > d->max_len)
        d->max_len = wire_len;

    d->last_ns = now;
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

    __u64 up = s->up.packets;
    __u64 dn = s->down.packets;
    __u64 total = up + dn;
    __u64 age_ns = (now > s->first_seen_ns) ? (now - s->first_seen_ns) : 0;

    /* Fast 500ms / 12-packet warmup so games get priority before resend spirals */
    if (total < 12 || age_ns < 500000000ULL) {
        s->classification = CLASS_UNKNOWN;
        s->reasons = REASON_TOO_FEW;
        return;
    }

    reasons |= REASON_SUSTAINED;

    /* Anti-bulk upload guard: reject heavy video/file uploads (>15% >=1000 B up) */
    if (up >= 16 && s->up.large_1000 * 100 > up * 15) {
        s->classification = CLASS_BULK;
        s->reasons = reasons | REASON_BULK_UP;
        return;
    }

    /*
     * Anti-bulk download guard:
     * Reject one-way/asymmetric media or file downloads (>=50% >=1000 B dn
     * when dn > 2*up, or >=75% >=1000 B dn overall).
     */
    if (dn >= 20 &&
        ((s->down.large_1000 * 100 >= dn * 50 && dn > up * 2) ||
         (s->down.large_1000 * 100 >= dn * 75))) {
        s->classification = CLASS_BULK;
        s->reasons = reasons | REASON_BULK_DOWN;
        return;
    }

    /* Sticky hysteresis: once REALTIME, stay REALTIME unless it becomes BULK above */
    if (prev_class == CLASS_REALTIME) {
        s->classification = CLASS_REALTIME;
        s->reasons = reasons | REASON_HYSTERESIS;
        return;
    }

    if (up >= 4 && dn >= 4)
        reasons |= REASON_BIDIR;

    if (up && s->up.small_512 * 100 >= up * 75)
        reasons |= REASON_SMALL_UP;

    /* Average cadence over flow lifetime (<=150ms = >=6.7 pps) */
    __u64 up_span = (s->up.last_ns > s->up.first_ns) ? (s->up.last_ns - s->up.first_ns) : 0;
    __u64 dn_span = (s->down.last_ns > s->down.first_ns) ? (s->down.last_ns - s->down.first_ns) : 0;

    if (up >= 4 && up_span > 0 && (up_span / up) <= 150000000ULL)
        reasons |= REASON_FAST_UP;

    if (dn >= 4 && dn_span > 0 && (dn_span / dn) <= 150000000ULL)
        reasons |= REASON_FAST_DOWN;

    if ((reasons & REASON_BIDIR) &&
        (reasons & REASON_SMALL_UP) &&
        (reasons & (REASON_FAST_UP | REASON_FAST_DOWN))) {
        s->classification = CLASS_REALTIME;
    } else if ((reasons & REASON_BIDIR) && (reasons & REASON_SMALL_UP)) {
        s->classification = CLASS_CANDIDATE;
    } else {
        s->classification = CLASS_UNKNOWN;
    }

    s->reasons = reasons;
}

SEC("classifier")
int classify_udp_v6(struct __sk_buff *skb)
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
    __u32 segs;
    __u32 wire_len;
    __u64 now;
    int upstream;

    if ((void *)(eth + 1) > data_end)
        return TC_ACT_OK;

    if (eth->h_proto != bpf_htons(ETH_P_IP))
        return TC_ACT_OK;

    ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        return TC_ACT_OK;

    if (ip->protocol != IPPROTO_UDP)
        return TC_ACT_OK;

    ihl = ip->ihl * 4;
    if (ihl < sizeof(*ip))
        return TC_ACT_OK;

    udp = (void *)ip + ihl;
    if ((void *)(udp + 1) > data_end)
        return TC_ACT_OK;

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
        return TC_ACT_OK;
    }

    now = bpf_ktime_get_ns();
    pkt_len = skb->len;

    /* GRO-aware segment sizing so eth0 rx-udp-gro-forwarding never fools size checks */
    segs = skb->gso_segs;
    if (segs > 1 && segs <= 64) {
        wire_len = pkt_len / segs;
    } else {
        segs = 1;
        wire_len = pkt_len;
    }

    state = bpf_map_lookup_elem(&flow_states, &key);
    if (!state) {
        zero.first_seen_ns = now;
        zero.last_seen_ns = now;
        bpf_map_update_elem(&flow_states, &key, &zero, BPF_NOEXIST);
        state = bpf_map_lookup_elem(&flow_states, &key);
        if (!state)
            return TC_ACT_OK;
    }

    if (upstream)
        update_dir(&state->up, segs, pkt_len, wire_len, now);
    else
        update_dir(&state->down, segs, pkt_len, wire_len, now);

    state->last_seen_ns = now;

    classify(state, key.remote_port, now);

    /* Mark all upstream packets of a REALTIME flow together (prevents reordering) */
    if (upstream && state->classification == CLASS_REALTIME)
        skb->mark |= V6_REALTIME_SKB_MARK;

    return TC_ACT_OK;
}

char LICENSE[] SEC("license") = "GPL";
