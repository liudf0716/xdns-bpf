#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <linux/tcp.h>
#include <linux/in.h>
#include <linux/pkt_cls.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#include "xdns_bpf.h"
#include "xdns_dns_parse.h"

/* Avoid kernel header `noinline` macro expanding inside __attribute__((noinline)) */
#ifdef __noinline
#undef __noinline
#define __noinline __attribute__((__noinline__))
#endif

#ifndef LIBBPF_PIN_BY_NAME
#define LIBBPF_PIN_BY_NAME 1
#endif

#define MAX_DNS_NAME_LEN XDNS_MAX_DNS_NAME_LEN
#define MAX_DNS_LABELS   8
#define UDP_PORT_PROBE_STEPS 16
#define UDP_IDLE_REUSE_NS    30000000000ULL

/* Domain proxy map: 64-bit domain hash -> 1 */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, __u64);
    __type(value, __u8);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} xdns_domains SEC(".maps");

/* DNS session map for reverse-SNAT */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct xdns_session_key);
    __type(value, struct xdns_session_val);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} xdns_sessions SEC(".maps");

/* TCP session map for transparent redirect and reverse-SNAT */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct xdns_tcp_session_key);
    __type(value, struct xdns_tcp_session_val);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} xdns_tcp_sessions SEC(".maps");

/* Socket cookie tracking map for Host mode transparent proxy */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, __u64);
    __type(value, struct xdns_cookie_val);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} xdns_cookie_map SEC(".maps");

/* Resolved IP set: IPv4 (network byte order) -> expire timestamp (ns) */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 32768);
    __type(key, __u32);
    __type(value, __u64);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} xdns_ip_set SEC(".maps");

/* Static CIDR set: LPM trie of IPv4 prefixes -> 1 */
struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 512);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct xdns_cidr_key);
    __type(value, __u8);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} xdns_cidr_set SEC(".maps");

/* UDP 5-tuple -> allocated mapped_sport (network byte order) */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, struct xdns_udp_5tuple_key);
    __type(value, __u16);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} xdns_udp_5tuple SEC(".maps");

/* UDP reverse map: mapped_sport (network byte order) -> original 5-tuple */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, __u16);
    __type(value, struct xdns_udp_nat_val);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} xdns_udp_rev_map SEC(".maps");

/* Monotonic port sequence counter for UDP mapped_sport allocation */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} xdns_udp_port_seq SEC(".maps");

/* Config map */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct xdns_config);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} xdns_config_map SEC(".maps");

/* Statistics */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct xdns_stats);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} xdns_stats_map SEC(".maps");

/* Traffic steered to each learned address. */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_PERCPU_HASH);
    __uint(max_entries, 32768);
    __type(key, __u32);
    __type(value, struct xdns_ip_traffic);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} xdns_ip_traffic SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 32768);
    __type(key, __u32);
    __type(value, struct xdns_ip_name);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} xdns_ip_name SEC(".maps");

/* DNS Header */
struct dnshdr {
    __u16 id;
    __u16 flags;
    __u16 qdcount;
    __u16 ancount;
    __u16 nscount;
    __u16 arcount;
} __attribute__((packed));

static __always_inline int is_proxied_ipv4(__u32 dst_ip, __u64 now, const struct xdns_config *cfg)
{
    if (xdns_is_unroutable_or_self_ipv4(dst_ip, cfg))
        return 0;

    __u64 *expire_ts = bpf_map_lookup_elem(&xdns_ip_set, &dst_ip);
    if (expire_ts && xdns_allow_ip_set_entry(dst_ip, *expire_ts, now, cfg))
        return 1;

    struct xdns_cidr_key ckey = {
        .prefixlen = 32,
        .addr = dst_ip,
    };
    __u8 *cidr_hit = bpf_map_lookup_elem(&xdns_cidr_set, &ckey);
    return cidr_hit ? 1 : 0;
}

static __always_inline struct iphdr *parse_ipv4_unfragmented(void *data, void *data_end)
{
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return 0;
    if (eth->h_proto != bpf_htons(ETH_P_IP))
        return 0;

    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        return 0;
    if (ip->version != 4 || ip->ihl < 5)
        return 0;
    if ((void *)((char *)ip + (ip->ihl * 4)) > data_end)
        return 0;
    /* Bypass any fragmented IPv4 packet (MF=1 or non-zero fragment offset) */
    if (ip->frag_off & bpf_htons(0x3FFF))
        return 0;

    return ip;
}

static __always_inline int pull_skb_if_needed(struct __sk_buff *skb, __u32 max_pull)
{
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    __u32 pull_len = skb->len < max_pull ? skb->len : max_pull;
    if (pull_len > 0 && (void *)((char *)data + pull_len) > data_end)
        return bpf_skb_pull_data(skb, pull_len);
    return 0;
}

static __always_inline struct xdns_stats *stats_slot(void)
{
    __u32 key = 0;
    return bpf_map_lookup_elem(&xdns_stats_map, &key);
}

/* Parse DNS QNAME and test against proxy domains (up to 3-label suffixes).
 * Uses a __noinline subprogram so 128-byte scanning fits comfortably within
 * BPF verifier stack and instruction budgets.
 */
static __noinline int match_dns_qname(struct __sk_buff *skb, __u32 udp_offset, __u64 *matched_hash)
{
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

    if (udp_offset < sizeof(struct ethhdr) + sizeof(struct iphdr) || udp_offset > 96U)
        return 0;

    __u32 qname_off = udp_offset + sizeof(struct udphdr) + sizeof(struct dnshdr);
    __u64 h_full = 0, h_sub3 = 0, h_sub2 = 0, h_sub1 = 0;
    __u32 qtype_off = 0;

    if (!xdns_parse_qname_hashes((const unsigned char *)data,
                                 (const unsigned char *)data_end,
                                 qname_off, &h_full, &h_sub3, &h_sub2, &h_sub1, &qtype_off))
        return 0;

    __u64 hit = 0;
    __u8 *found = bpf_map_lookup_elem(&xdns_domains, &h_full);
    if (found && *found == 1) {
        hit = h_full;
    } else if (h_sub3) {
        found = bpf_map_lookup_elem(&xdns_domains, &h_sub3);
        if (found && *found == 1)
            hit = h_sub3;
    }
    if (!hit && h_sub2) {
        found = bpf_map_lookup_elem(&xdns_domains, &h_sub2);
        if (found && *found == 1)
            hit = h_sub2;
    }
    if (!hit && h_sub1) {
        found = bpf_map_lookup_elem(&xdns_domains, &h_sub1);
        if (found && *found == 1)
            hit = h_sub1;
    }
    if (!hit)
        return 0;

    if (qtype_off > 256U)
        return 0;
    unsigned char *qtype_ptr = (unsigned char *)data + qtype_off;
    if ((void *)(qtype_ptr + 2) > data_end)
        return 0;

    __u16 qtype = 0;
    __builtin_memcpy(&qtype, qtype_ptr, 2);
    if (qtype != bpf_htons(1))
        return 0;

    if (matched_hash)
        *matched_hash = hit;
    return 1;
}

/* Parse Answer RRs from an authenticated DNS response and cache global IPv4
 * A records into xdns_ip_set / xdns_ip_name.
 */
static __noinline int learn_dns_answers(struct __sk_buff *skb, __u32 udp_offset, __u64 name_hash)
{
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

    if (udp_offset < sizeof(struct ethhdr) + sizeof(struct iphdr) || udp_offset > 96U)
        return 0;

    __u32 cfg_key = 0;
    struct xdns_config *cfg = bpf_map_lookup_elem(&xdns_config_map, &cfg_key);
    if (!cfg)
        return 0;

    __u32 dns_off = udp_offset + sizeof(struct udphdr);
    struct dnshdr *dns = (void *)((char *)data + dns_off);
    if ((void *)(dns + 1) > data_end)
        return 0;

    __u16 qdcount = bpf_ntohs(dns->qdcount);
    __u16 ancount = bpf_ntohs(dns->ancount);
    if (ancount == 0)
        return 0;

    __u32 off = 0;
    if (!xdns_dns_answers_start((const unsigned char *)data,
                                (const unsigned char *)data_end,
                                dns_off, qdcount, &off))
        return 0;

    struct xdns_stats *stats = stats_slot();
    __u64 now = bpf_ktime_get_ns();
    int learned = 0;

    for (int a = 0; a < XDNS_MAX_DNS_ANSWERS; a++) {
        if ((__u16)a >= ancount)
            break;

        __u16 atype = 0, rdlen = 0;
        __u32 attl = 0, ans_ip = 0;
        if (!xdns_next_answer_rr((const unsigned char *)data,
                                 (const unsigned char *)data_end,
                                 &off, &atype, &attl, &rdlen, &ans_ip))
            break;

        if (atype == 1 && rdlen == 4 && ans_ip != 0 &&
            !xdns_is_bogon_or_self_ipv4(ans_ip, cfg)) {
            /* Do not overwrite permanent static redirect entries */
            __u64 *existing = bpf_map_lookup_elem(&xdns_ip_set, &ans_ip);
            if (!existing || *existing != 0xFFFFFFFFFFFFFFFFULL) {
                __u32 ttl_sec = attl;
                if (ttl_sec < 60) ttl_sec = 60;
                if (ttl_sec > 86400) ttl_sec = 86400;

                __u64 expire_ts = now + ((__u64)ttl_sec * 1000000000ULL);
                if (bpf_map_update_elem(&xdns_ip_set, &ans_ip, &expire_ts, BPF_ANY) == 0) {
                    if (stats) stats->dns_answers_learned++;
                    if (name_hash) {
                        struct xdns_ip_name nm = { .hash = name_hash };
                        bpf_map_update_elem(&xdns_ip_name, &ans_ip, &nm, BPF_ANY);
                    }
                    learned++;
                }
            }
        }
    }

    return learned;
}

/* Same 4-second slot estimator as aw-bpf update_stats(), safe under SMP.
 * Must only be called on map-value pointers (uses atomic map ops).
 */
static __always_inline void account_session(struct xdns_tcp_session_val *v, __u32 bytes, __u64 now)
{
    __u32 now_sec = (__u32)(now / 1000000000ULL);
    __u32 est_slot = now_sec / 4;
    __u32 old_slot = v->est_slot;

    if (est_slot == old_slot) {
        __sync_fetch_and_add(&v->cur_s_bytes, bytes);
    } else if (est_slot > old_slot) {
        v->prev_s_bytes = (est_slot == old_slot + 1) ? v->cur_s_bytes : 0;
        v->cur_s_bytes = bytes;
        v->est_slot = est_slot;
    }
    __sync_fetch_and_add(&v->bytes, (__u64)bytes);
    __sync_fetch_and_add(&v->packets, 1ULL);
    v->timestamp = now;
}

static __always_inline void account_ip(__u32 ip, __u32 bytes, int new_conn)
{
    struct xdns_ip_traffic *t = bpf_map_lookup_elem(&xdns_ip_traffic, &ip);
    if (!t) {
        struct xdns_ip_traffic zero = {};
        bpf_map_update_elem(&xdns_ip_traffic, &ip, &zero, BPF_NOEXIST);
        t = bpf_map_lookup_elem(&xdns_ip_traffic, &ip);
    }
    if (!t)
        return;
    if (bytes || !new_conn) {
        t->packets++;
        t->bytes += bytes;
    }
    if (new_conn)
        t->connections++;
}

static __noinline int handle_udp_outbound_nat(struct __sk_buff *skb, struct xdns_config *cfg)
{
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    struct iphdr *ip = parse_ipv4_unfragmented(data, data_end);
    if (!ip)
        return TC_ACT_UNSPEC;

    struct udphdr *udp = (void *)((char *)ip + (ip->ihl * 4));
    if ((void *)(udp + 1) > data_end)
        return TC_ACT_UNSPEC;

    if (!cfg->xkcp_udp_ip || !cfg->xkcp_udp_port || ip->daddr == cfg->xkcp_udp_ip)
        return TC_ACT_UNSPEC;

    __u64 now = bpf_ktime_get_ns();
    if (!is_proxied_ipv4(ip->daddr, now, cfg))
        return TC_ACT_UNSPEC;

    struct xdns_udp_5tuple_key ukey = {
        .client_ip = ip->saddr,
        .orig_dst_ip = ip->daddr,
        .client_port = udp->source,
        .orig_dst_port = udp->dest,
    };
    struct xdns_udp_nat_val nval = {
        .client_ip = ip->saddr,
        .orig_dst_ip = ip->daddr,
        .client_port = udp->source,
        .orig_dst_port = udp->dest,
        .mapped_sport = 0,
        .pad = 0,
        .timestamp = now,
    };

    __u16 *existing_port = bpf_map_lookup_elem(&xdns_udp_5tuple, &ukey);
    __u16 mapped_sport = 0;
    int is_new_conn = 0;

    if (existing_port) {
        __u16 cand = *existing_port;
        struct xdns_udp_nat_val *rev = bpf_map_lookup_elem(&xdns_udp_rev_map, &cand);
        if (rev && rev->client_ip == ip->saddr && rev->orig_dst_ip == ip->daddr &&
            rev->client_port == udp->source && rev->orig_dst_port == udp->dest) {
            mapped_sport = cand;
            nval.mapped_sport = cand;
            bpf_map_update_elem(&xdns_udp_rev_map, &cand, &nval, BPF_ANY);
        } else if (!rev) {
            nval.mapped_sport = cand;
            if (bpf_map_update_elem(&xdns_udp_rev_map, &cand, &nval, BPF_NOEXIST) == 0)
                mapped_sport = cand;
        }
    }

    if (!mapped_sport) {
        is_new_conn = 1;
        __u32 seq_key = 0;
        __u32 *seq_ptr = bpf_map_lookup_elem(&xdns_udp_port_seq, &seq_key);
        __u32 base_seq = seq_ptr ? __sync_fetch_and_add(seq_ptr, 1) : bpf_get_prandom_u32();

        for (int probe = 0; probe < UDP_PORT_PROBE_STEPS; probe++) {
            __u16 cand = bpf_htons((__u16)(20000U + ((base_seq + (__u32)probe) % 40000U)));
            struct xdns_udp_nat_val *old = bpf_map_lookup_elem(&xdns_udp_rev_map, &cand);
            if (!old) {
                nval.mapped_sport = cand;
                if (bpf_map_update_elem(&xdns_udp_rev_map, &cand, &nval, BPF_NOEXIST) == 0) {
                    mapped_sport = cand;
                    break;
                }
            } else if (old->client_ip == ip->saddr && old->orig_dst_ip == ip->daddr &&
                       old->client_port == udp->source && old->orig_dst_port == udp->dest) {
                nval.mapped_sport = cand;
                bpf_map_update_elem(&xdns_udp_rev_map, &cand, &nval, BPF_ANY);
                mapped_sport = cand;
                break;
            } else if (now > old->timestamp && (now - old->timestamp) > UDP_IDLE_REUSE_NS) {
                struct xdns_udp_5tuple_key old_ukey = {
                    .client_ip = old->client_ip,
                    .orig_dst_ip = old->orig_dst_ip,
                    .client_port = old->client_port,
                    .orig_dst_port = old->orig_dst_port,
                };
                bpf_map_delete_elem(&xdns_udp_5tuple, &old_ukey);
                nval.mapped_sport = cand;
                if (bpf_map_update_elem(&xdns_udp_rev_map, &cand, &nval, BPF_ANY) == 0) {
                    mapped_sport = cand;
                    break;
                }
            }
        }
        if (!mapped_sport)
            return TC_ACT_UNSPEC;
        bpf_map_update_elem(&xdns_udp_5tuple, &ukey, &mapped_sport, BPF_ANY);
    }

    struct xdns_stats *stats = stats_slot();
    if (stats) {
        stats->udp_packets++;
        stats->udp_bytes += bpf_ntohs(ip->tot_len);
    }
    account_ip(ip->daddr, bpf_ntohs(ip->tot_len), is_new_conn);

    __u32 udp_offset = sizeof(struct ethhdr) + (ip->ihl * 4);
    __u32 old_daddr = ip->daddr;
    __u32 new_daddr = cfg->xkcp_udp_ip;
    __u16 old_sport = udp->source;
    __u16 old_dport = udp->dest;
    __u16 new_dport = cfg->xkcp_udp_port;
    int has_csum = (udp->check != 0);

    ip->daddr = new_daddr;
    udp->source = mapped_sport;
    udp->dest = new_dport;

    bpf_l3_csum_replace(skb, sizeof(struct ethhdr) + offsetof(struct iphdr, check),
                        old_daddr, new_daddr, 4);
    if (has_csum) {
        bpf_l4_csum_replace(skb, udp_offset + offsetof(struct udphdr, check),
                            old_daddr, new_daddr, 4 | BPF_F_PSEUDO_HDR | BPF_F_MARK_MANGLED_0);
        bpf_l4_csum_replace(skb, udp_offset + offsetof(struct udphdr, check),
                            old_sport, mapped_sport, 2 | BPF_F_MARK_MANGLED_0);
        bpf_l4_csum_replace(skb, udp_offset + offsetof(struct udphdr, check),
                            old_dport, new_dport, 2 | BPF_F_MARK_MANGLED_0);
    }
    return TC_ACT_UNSPEC;
}

static __noinline int handle_udp_inbound_nat(struct __sk_buff *skb)
{
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    struct iphdr *ip = parse_ipv4_unfragmented(data, data_end);
    if (!ip)
        return TC_ACT_UNSPEC;

    struct udphdr *udp = (void *)((char *)ip + (ip->ihl * 4));
    if ((void *)(udp + 1) > data_end)
        return TC_ACT_UNSPEC;

    __u32 cfg_key = 0;
    struct xdns_config *cfg = bpf_map_lookup_elem(&xdns_config_map, &cfg_key);
    if (!cfg || !cfg->xkcp_udp_ip || !cfg->xkcp_udp_port ||
        ip->saddr != cfg->xkcp_udp_ip || udp->source != cfg->xkcp_udp_port)
        return TC_ACT_UNSPEC;

    __u16 mapped_sport = udp->dest;
    struct xdns_udp_nat_val *nval = bpf_map_lookup_elem(&xdns_udp_rev_map, &mapped_sport);
    if (!nval || nval->client_ip != ip->daddr || nval->mapped_sport != mapped_sport)
        return TC_ACT_UNSPEC;

    nval->timestamp = bpf_ktime_get_ns();

    struct xdns_stats *stats = stats_slot();
    if (stats) {
        stats->udp_packets++;
        stats->udp_bytes += bpf_ntohs(ip->tot_len);
    }
    account_ip(nval->orig_dst_ip, bpf_ntohs(ip->tot_len), 0);

    __u32 udp_offset = sizeof(struct ethhdr) + (ip->ihl * 4);
    __u32 old_saddr = ip->saddr;
    __u32 new_saddr = nval->orig_dst_ip;
    __u16 old_sport = udp->source;
    __u16 new_sport = nval->orig_dst_port;
    __u16 old_dport = udp->dest;
    __u16 new_dport = nval->client_port;
    int has_csum = (udp->check != 0);

    ip->saddr = new_saddr;
    udp->source = new_sport;
    udp->dest = new_dport;

    bpf_l3_csum_replace(skb, sizeof(struct ethhdr) + offsetof(struct iphdr, check),
                        old_saddr, new_saddr, 4);
    if (has_csum) {
        bpf_l4_csum_replace(skb, udp_offset + offsetof(struct udphdr, check),
                            old_saddr, new_saddr, 4 | BPF_F_PSEUDO_HDR | BPF_F_MARK_MANGLED_0);
        bpf_l4_csum_replace(skb, udp_offset + offsetof(struct udphdr, check),
                            old_sport, new_sport, 2 | BPF_F_MARK_MANGLED_0);
        bpf_l4_csum_replace(skb, udp_offset + offsetof(struct udphdr, check),
                            old_dport, new_dport, 2 | BPF_F_MARK_MANGLED_0);
    }
    return TC_ACT_UNSPEC;
}

/*
 * Process outbound traffic (Client requests):
 * - DNS query interception and DNAT redirect to xkcptun DNS port
 * - TCP SYN interception and redirect to xkcptun transparent proxy port
 */
static __always_inline int process_outbound(struct __sk_buff *skb)
{
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

    struct iphdr *ip = parse_ipv4_unfragmented(data, data_end);
    if (!ip)
        return TC_ACT_UNSPEC;

    __u32 cfg_key = 0;
    struct xdns_config *cfg = bpf_map_lookup_elem(&xdns_config_map, &cfg_key);
    if (!cfg || cfg->enabled == 0)
        return TC_ACT_UNSPEC;

    struct xdns_stats *stats = stats_slot();

    /* 1. Handle UDP DNS queries */
    if (ip->protocol == IPPROTO_UDP) {
        struct udphdr *udp = (void *)((char *)ip + (ip->ihl * 4));
        if ((void *)(udp + 1) > data_end) {
            if (pull_skb_if_needed(skb, 512) < 0)
                return TC_ACT_UNSPEC;
            data = (void *)(long)skb->data;
            data_end = (void *)(long)skb->data_end;
            ip = parse_ipv4_unfragmented(data, data_end);
            if (!ip)
                return TC_ACT_UNSPEC;
            udp = (void *)((char *)ip + (ip->ihl * 4));
            if ((void *)(udp + 1) > data_end)
                return TC_ACT_UNSPEC;
        }

        if (udp->dest == bpf_htons(53)) {
            if (pull_skb_if_needed(skb, 512) < 0)
                return TC_ACT_UNSPEC;
            data = (void *)(long)skb->data;
            data_end = (void *)(long)skb->data_end;
            ip = parse_ipv4_unfragmented(data, data_end);
            if (!ip)
                return TC_ACT_UNSPEC;
            udp = (void *)((char *)ip + (ip->ihl * 4));
            if ((void *)(udp + 1) > data_end)
                return TC_ACT_UNSPEC;

            __u32 udp_offset = sizeof(struct ethhdr) + (ip->ihl * 4);
            struct dnshdr *dns = (void *)((char *)udp + sizeof(struct udphdr));
            if ((void *)(dns + 1) > data_end)
                return TC_ACT_UNSPEC;

            /* Check QR == 0 (Query) and QDCOUNT > 0 */
            if ((bpf_ntohs(dns->flags) & 0x8000) == 0 && bpf_ntohs(dns->qdcount) > 0) {
                __u16 dns_id = dns->id;
                __u64 name_hash = 0;
                if (match_dns_qname(skb, udp_offset, &name_hash)) {
                    if (!cfg->xkcp_dns_ip || !cfg->xkcp_dns_port) {
                        if (stats) stats->dns_forward_failed++;
                        return TC_ACT_UNSPEC;
                    }

                    /* Reload packet pointers after __noinline subprogram call */
                    data = (void *)(long)skb->data;
                    data_end = (void *)(long)skb->data_end;
                    ip = parse_ipv4_unfragmented(data, data_end);
                    if (!ip)
                        return TC_ACT_UNSPEC;
                    udp = (void *)((char *)ip + (ip->ihl * 4));
                    if ((void *)(udp + 1) > data_end)
                        return TC_ACT_UNSPEC;
                    udp_offset = sizeof(struct ethhdr) + (ip->ihl * 4);

                    if (stats) stats->dns_queries_proxied++;

                    /* Record session for reverse-SNAT */
                    struct xdns_session_key s_key = {
                        .client_ip = ip->saddr,
                        .client_port = udp->source,
                        .tx_id = dns_id,
                    };
                    struct xdns_session_val s_val = {
                        .orig_dst_ip = ip->daddr,
                        .orig_dst_port = udp->dest,
                        .pad = 0,
                        .timestamp = bpf_ktime_get_ns(),
                        .name_hash = name_hash,
                    };
                    bpf_map_update_elem(&xdns_sessions, &s_key, &s_val, BPF_ANY);

                    /* DNAT: Rewrite IP and Port to xkcptun DNS port (5353) */
                    __u32 old_daddr = ip->daddr;
                    __u32 new_daddr = cfg->xkcp_dns_ip;
                    __u16 old_dport = udp->dest;
                    __u16 new_dport = cfg->xkcp_dns_port;
                    int has_csum = (udp->check != 0);

                    ip->daddr = new_daddr;
                    udp->dest = new_dport;

                    bpf_l3_csum_replace(skb, sizeof(struct ethhdr) + offsetof(struct iphdr, check),
                                        old_daddr, new_daddr, 4);
                    if (has_csum) {
                        bpf_l4_csum_replace(skb, udp_offset + offsetof(struct udphdr, check),
                                            old_daddr, new_daddr, 4 | BPF_F_PSEUDO_HDR | BPF_F_MARK_MANGLED_0);
                        bpf_l4_csum_replace(skb, udp_offset + offsetof(struct udphdr, check),
                                            old_dport, new_dport, 2 | BPF_F_MARK_MANGLED_0);
                    }

                    /* Cascade to downstream filter */
                    return TC_ACT_UNSPEC;
                }
                if (stats) stats->dns_queries_passed++;
            }
        } else {
            return handle_udp_outbound_nat(skb, cfg);
        }
    }

    /* 2. Handle TCP traffic for proxied target IPs */
    if (ip->protocol == IPPROTO_TCP) {
        if (!cfg->xkcp_tcp_ip || !cfg->xkcp_tcp_port || ip->daddr == cfg->xkcp_tcp_ip)
            return TC_ACT_UNSPEC;

        struct tcphdr *tcp = (void *)((char *)ip + (ip->ihl * 4));
        if ((void *)(tcp + 1) > data_end)
            return TC_ACT_UNSPEC;

        struct xdns_tcp_session_key t_key = {
            .client_ip = ip->saddr,
            .client_port = tcp->source,
            .pad = 0,
        };

        int is_syn = (tcp->syn && !tcp->ack);
        int is_rst = tcp->rst;
        int redirect = 0;

        if (is_syn) {
            /* A pure SYN packet indicates a brand-new TCP connection.
             * Always verify destination IP against dynamic xdns_ip_set / CIDR.
             */
            __u32 dst_ip = ip->daddr;
            __u64 now = bpf_ktime_get_ns();

            if (is_proxied_ipv4(dst_ip, now, cfg)) {
                __u32 pkt_len = bpf_ntohs(ip->tot_len);
                __u32 now_sec = (__u32)(now / 1000000000ULL);
                if (stats) stats->tcp_connections++;
                account_ip(ip->daddr, pkt_len, 1);

                struct xdns_tcp_session_val t_val = {
                    .orig_dst_ip = ip->daddr,
                    .orig_dst_port = tcp->dest,
                    .pad = 0,
                    .timestamp = now,
                    .packets = 1,
                    .bytes = pkt_len,
                    .cur_s_bytes = pkt_len,
                    .prev_s_bytes = 0,
                    .est_slot = now_sec / 4,
                    .reserved = 0,
                };
                bpf_map_update_elem(&xdns_tcp_sessions, &t_key, &t_val, BPF_ANY);
                redirect = 1;
            } else {
                /* New connection to non-proxied IP: clear any stale session
                 * lingering on this reused client ephemeral port.
                 */
                bpf_map_delete_elem(&xdns_tcp_sessions, &t_key);
            }
        } else {
            /* Established packet: verify session matches exact original destination */
            struct xdns_tcp_session_val *existing = bpf_map_lookup_elem(&xdns_tcp_sessions, &t_key);
            __u64 now = bpf_ktime_get_ns();
            if (existing && existing->orig_dst_ip == ip->daddr && existing->orig_dst_port == tcp->dest) {
                redirect = 1;
                if (stats) {
                    stats->tcp_packets++;
                    stats->tcp_bytes += bpf_ntohs(ip->tot_len);
                }
                account_ip(existing->orig_dst_ip, bpf_ntohs(ip->tot_len), 0);
                account_session(existing, bpf_ntohs(ip->tot_len), now);
                if (is_rst) {
                    bpf_map_delete_elem(&xdns_tcp_sessions, &t_key);
                }
            }
        }

        if (redirect) {
            if (is_syn && stats) {
                stats->tcp_packets++;
                stats->tcp_bytes += bpf_ntohs(ip->tot_len);
            }
            /* DNAT: Rewrite destination to xkcptun transparent proxy port */
            __u32 old_daddr = ip->daddr;
            __u32 new_daddr = cfg->xkcp_tcp_ip;
            __u16 old_dport = tcp->dest;
            __u16 new_dport = cfg->xkcp_tcp_port;

            __u32 tcp_offset = sizeof(struct ethhdr) + (ip->ihl * 4);

            ip->daddr = new_daddr;
            tcp->dest = new_dport;

            bpf_l3_csum_replace(skb, sizeof(struct ethhdr) + offsetof(struct iphdr, check),
                                old_daddr, new_daddr, 4);

            bpf_l4_csum_replace(skb, tcp_offset + offsetof(struct tcphdr, check),
                                old_daddr, new_daddr, 4 | BPF_F_PSEUDO_HDR);
            bpf_l4_csum_replace(skb, tcp_offset + offsetof(struct tcphdr, check),
                                old_dport, new_dport, 2);

            /* Cascade to downstream filter */
            return TC_ACT_UNSPEC;
        }
    }

    /* Fall through to next filter */
    return TC_ACT_UNSPEC;
}

/*
 * Process inbound traffic (Server/Tunnel responses):
 * - Validate DNS session BEFORE parsing/learning DNS response answers
 * - Parse DNS response answers and cache global IPv4 IPs into xdns_ip_set with TTL
 * - Reverse-SNAT for DNS query replies
 * - Reverse-SNAT for TCP proxy return packets
 */
static __always_inline int process_inbound(struct __sk_buff *skb)
{
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

    struct iphdr *ip = parse_ipv4_unfragmented(data, data_end);
    if (!ip)
        return TC_ACT_UNSPEC;

    __u32 cfg_key = 0;
    struct xdns_config *cfg = bpf_map_lookup_elem(&xdns_config_map, &cfg_key);
    if (!cfg || cfg->enabled == 0)
        return TC_ACT_UNSPEC;

    /* 1. Handle UDP DNS responses from xkcptun */
    if (ip->protocol == IPPROTO_UDP) {
        struct udphdr *udp = (void *)((char *)ip + (ip->ihl * 4));
        if ((void *)(udp + 1) > data_end) {
            if (pull_skb_if_needed(skb, 512) < 0)
                return TC_ACT_UNSPEC;
            data = (void *)(long)skb->data;
            data_end = (void *)(long)skb->data_end;
            ip = parse_ipv4_unfragmented(data, data_end);
            if (!ip)
                return TC_ACT_UNSPEC;
            udp = (void *)((char *)ip + (ip->ihl * 4));
            if ((void *)(udp + 1) > data_end)
                return TC_ACT_UNSPEC;
        }

        /* Check if packet is DNS response from configured xkcptun DNS endpoint */
        if (cfg->xkcp_dns_ip && cfg->xkcp_dns_port &&
            ip->saddr == cfg->xkcp_dns_ip && udp->source == cfg->xkcp_dns_port) {
            if (pull_skb_if_needed(skb, XDNS_MAX_DNS_PKT_OFF) < 0)
                return TC_ACT_UNSPEC;
            data = (void *)(long)skb->data;
            data_end = (void *)(long)skb->data_end;
            ip = parse_ipv4_unfragmented(data, data_end);
            if (!ip)
                return TC_ACT_UNSPEC;
            udp = (void *)((char *)ip + (ip->ihl * 4));
            if ((void *)(udp + 1) > data_end)
                return TC_ACT_UNSPEC;

            struct dnshdr *dns = (void *)((char *)udp + sizeof(struct udphdr));
            if ((void *)(dns + 1) > data_end)
                return TC_ACT_UNSPEC;

            /* QR == 1 (Response) */
            if ((bpf_ntohs(dns->flags) & 0x8000) != 0) {
                struct xdns_stats *stats = stats_slot();

                /* Lookup session FIRST before parsing/learning any DNS answers */
                struct xdns_session_key s_key = {
                    .client_ip = ip->daddr,
                    .client_port = udp->dest,
                    .tx_id = dns->id,
                };
                struct xdns_session_val *s_val = bpf_map_lookup_elem(&xdns_sessions, &s_key);
                if (!s_val) {
                    if (stats) stats->dns_forward_failed++;
                    return TC_ACT_UNSPEC;
                }

                __u32 new_saddr = s_val->orig_dst_ip;
                __u16 new_sport = s_val->orig_dst_port;
                __u64 name_hash = s_val->name_hash;
                __u16 ancount = bpf_ntohs(dns->ancount);
                __u32 udp_offset = sizeof(struct ethhdr) + (ip->ihl * 4);

                if (ancount > 0) {
                    learn_dns_answers(skb, udp_offset, name_hash);

                    /* Reload packet pointers after __noinline subprogram call */
                    data = (void *)(long)skb->data;
                    data_end = (void *)(long)skb->data_end;
                    ip = parse_ipv4_unfragmented(data, data_end);
                    if (!ip)
                        return TC_ACT_UNSPEC;
                    udp = (void *)((char *)ip + (ip->ihl * 4));
                    if ((void *)(udp + 1) > data_end)
                        return TC_ACT_UNSPEC;
                    udp_offset = sizeof(struct ethhdr) + (ip->ihl * 4);
                }

                __u32 old_saddr = ip->saddr;
                __u16 old_sport = udp->source;
                int has_csum = (udp->check != 0);

                ip->saddr = new_saddr;
                udp->source = new_sport;

                bpf_l3_csum_replace(skb, sizeof(struct ethhdr) + offsetof(struct iphdr, check),
                                    old_saddr, new_saddr, 4);
                if (has_csum) {
                    bpf_l4_csum_replace(skb, udp_offset + offsetof(struct udphdr, check),
                                        old_saddr, new_saddr, 4 | BPF_F_PSEUDO_HDR | BPF_F_MARK_MANGLED_0);
                    bpf_l4_csum_replace(skb, udp_offset + offsetof(struct udphdr, check),
                                        old_sport, new_sport, 2 | BPF_F_MARK_MANGLED_0);
                }

                bpf_map_delete_elem(&xdns_sessions, &s_key);
                /* Cascade to downstream filter */
                return TC_ACT_UNSPEC;
            }
        } else {
            return handle_udp_inbound_nat(skb);
        }
    }

    /* 2. Handle TCP traffic returning from xkcptun transparent proxy */
    if (ip->protocol == IPPROTO_TCP) {
        struct tcphdr *tcp = (void *)((char *)ip + (ip->ihl * 4));
        if ((void *)(tcp + 1) > data_end)
            return TC_ACT_UNSPEC;

        /* Check if packet originated from xkcptun TCP redirect port */
        if (cfg->xkcp_tcp_ip && cfg->xkcp_tcp_port &&
            ip->saddr == cfg->xkcp_tcp_ip && tcp->source == cfg->xkcp_tcp_port) {
            struct xdns_tcp_session_key t_key = {
                .client_ip = ip->daddr,
                .client_port = tcp->dest,
                .pad = 0,
            };
            struct xdns_tcp_session_val *t_val = bpf_map_lookup_elem(&xdns_tcp_sessions, &t_key);
            if (t_val) {
                struct xdns_stats *stats = stats_slot();
                __u64 now = bpf_ktime_get_ns();
                if (stats) {
                    stats->tcp_packets++;
                    stats->tcp_bytes += bpf_ntohs(ip->tot_len);
                }
                account_ip(t_val->orig_dst_ip, bpf_ntohs(ip->tot_len), 0);
                account_session(t_val, bpf_ntohs(ip->tot_len), now);

                __u32 old_saddr = ip->saddr;
                __u32 new_saddr = t_val->orig_dst_ip;
                __u16 old_sport = tcp->source;
                __u16 new_sport = t_val->orig_dst_port;

                __u32 tcp_offset = sizeof(struct ethhdr) + (ip->ihl * 4);
                int is_rst = tcp->rst;

                ip->saddr = new_saddr;
                tcp->source = new_sport;

                bpf_l3_csum_replace(skb, sizeof(struct ethhdr) + offsetof(struct iphdr, check),
                                    old_saddr, new_saddr, 4);

                bpf_l4_csum_replace(skb, tcp_offset + offsetof(struct tcphdr, check),
                                    old_saddr, new_saddr, 4 | BPF_F_PSEUDO_HDR);
                bpf_l4_csum_replace(skb, tcp_offset + offsetof(struct tcphdr, check),
                                    old_sport, new_sport, 2);

                /* Only delete immediately on RST; keep FIN for 4-way handshake and LRU eviction */
                if (is_rst) {
                    bpf_map_delete_elem(&xdns_tcp_sessions, &t_key);
                }

                /* Cascade to downstream filter */
                return TC_ACT_UNSPEC;
            }
        }
    }

    return TC_ACT_UNSPEC;
}

/*
 * XDNS_MODE_GATEWAY controls whether we are running on a Router/Gateway or Host:
 * - XDNS_MODE_GATEWAY = 1 (Gateway Mode): Ingress intercepts LAN clients, Egress handles return traffic
 * - XDNS_MODE_GATEWAY = 0 (Host Mode, Default): Egress intercepts local host apps, Ingress handles return traffic
 */
#ifndef XDNS_MODE_GATEWAY
#define XDNS_MODE_GATEWAY 0
#endif

SEC("tc/ingress")
int tc_xdns_ingress(struct __sk_buff *skb)
{
#if XDNS_MODE_GATEWAY
    return process_outbound(skb);
#else
    return process_inbound(skb);
#endif
}

SEC("tc/egress")
int tc_xdns_egress(struct __sk_buff *skb)
{
#if XDNS_MODE_GATEWAY
    return process_inbound(skb);
#else
    return process_outbound(skb);
#endif
}

#define SOL_IP 0
#define SO_ORIGINAL_DST 80
#define AF_INET 2

/*
 * Host Mode cgroup programs:
 * Intercept connect(), track socket cookies upon establishment,
 * and provide original destination via getsockopt(SO_ORIGINAL_DST).
 */
SEC("cgroup/connect4")
int xdns_connect4(struct bpf_sock_addr *ctx)
{
    __u32 cfg_key = 0;
    struct xdns_config *cfg = bpf_map_lookup_elem(&xdns_config_map, &cfg_key);
    if (!cfg || cfg->enabled == 0)
        return 1;

    /* Handle UDP DNS connect redirect (optional for connected UDP sockets) */
    if (ctx->protocol == IPPROTO_UDP && ctx->user_port == bpf_htons(53)) {
        struct xdns_stats *stats = stats_slot();
        if (cfg->xkcp_dns_ip && cfg->xkcp_dns_port) {
            if (ctx->user_ip4 == cfg->xkcp_dns_ip && ctx->user_port == cfg->xkcp_dns_port)
                return 1;
            ctx->user_ip4 = cfg->xkcp_dns_ip;
            ctx->user_port = cfg->xkcp_dns_port;
            if (stats) stats->dns_queries_proxied++;
        } else if (stats) {
            stats->dns_forward_failed++;
        }
        return 1;
    }

    /* Handle TCP connections */
    if (ctx->protocol == IPPROTO_TCP) {
        __u32 dst_ip = ctx->user_ip4;
        if (!cfg->xkcp_tcp_ip || !cfg->xkcp_tcp_port || dst_ip == cfg->xkcp_tcp_ip)
            return 1;

        __u64 now = bpf_ktime_get_ns();
        if (is_proxied_ipv4(dst_ip, now, cfg)) {
            __u64 cookie = bpf_get_socket_cookie(ctx);
            struct xdns_cookie_val val = {
                .orig_dst_ip = dst_ip,
                .orig_dst_port = ctx->user_port,
                .pad = 0,
            };
            bpf_map_update_elem(&xdns_cookie_map, &cookie, &val, BPF_ANY);

            /* Redirect to configured transparent TCP proxy address */
            ctx->user_ip4 = cfg->xkcp_tcp_ip;
            ctx->user_port = cfg->xkcp_tcp_port;

            struct xdns_stats *stats = stats_slot();
            if (stats) stats->tcp_connections++;
            account_ip(dst_ip, 0, 1);
        }
    }
    return 1;
}

SEC("cgroup/sendmsg4")
int xdns_sendmsg4(struct bpf_sock_addr *ctx)
{
    __u32 cfg_key = 0;
    struct xdns_config *cfg = bpf_map_lookup_elem(&xdns_config_map, &cfg_key);
    if (!cfg || cfg->enabled == 0)
        return 1;

    /* Intercept unconnected UDP DNS queries (standard getaddrinfo / musl / glibc) */
    if (ctx->user_port == bpf_htons(53)) {
        struct xdns_stats *stats = stats_slot();
        if (cfg->xkcp_dns_ip && cfg->xkcp_dns_port) {
            if (ctx->user_ip4 == cfg->xkcp_dns_ip && ctx->user_port == cfg->xkcp_dns_port)
                return 1;
            ctx->user_ip4 = cfg->xkcp_dns_ip;
            ctx->user_port = cfg->xkcp_dns_port;
            if (stats) stats->dns_queries_proxied++;
        } else if (stats) {
            stats->dns_forward_failed++;
        }
    }
    return 1;
}

SEC("sockops")
int xdns_sockops(struct bpf_sock_ops *skops)
{
    if (skops->op == BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB) {
        __u64 cookie = bpf_get_socket_cookie(skops);
        struct xdns_cookie_val *val = bpf_map_lookup_elem(&xdns_cookie_map, &cookie);
        if (val) {
            /* skops->local_port is stored in host byte order */
            struct xdns_tcp_session_key key = {
                .client_ip = skops->local_ip4,
                .client_port = bpf_htons((__u16)skops->local_port),
                .pad = 0,
            };
            struct xdns_tcp_session_val sval = {
                .orig_dst_ip = val->orig_dst_ip,
                .orig_dst_port = val->orig_dst_port,
                .pad = 0,
                .timestamp = bpf_ktime_get_ns(),
            };
            bpf_map_update_elem(&xdns_tcp_sessions, &key, &sval, BPF_ANY);
            bpf_map_delete_elem(&xdns_cookie_map, &cookie);
        }
    }
    return 1;
}

SEC("cgroup/getsockopt")
int xdns_getsockopt(struct bpf_sockopt *ctx)
{
    if (ctx->level == SOL_IP && ctx->optname == SO_ORIGINAL_DST) {
        struct bpf_sock *sk = ctx->sk;
        if (sk) {
            /* Look up original destination using client endpoint */
            struct xdns_tcp_session_key key = {
                .client_ip = sk->dst_ip4,
                .client_port = bpf_htons((__u16)sk->dst_port),
                .pad = 0,
            };
            struct xdns_tcp_session_val *sval = bpf_map_lookup_elem(&xdns_tcp_sessions, &key);
            if (!sval) {
                key.client_port = (__u16)sk->dst_port;
                sval = bpf_map_lookup_elem(&xdns_tcp_sessions, &key);
            }

            if (sval) {
                struct sockaddr_in *sa = ctx->optval;
                if ((void *)(sa + 1) <= ctx->optval_end) {
                    sa->sin_family = AF_INET;
                    sa->sin_port = sval->orig_dst_port;
                    sa->sin_addr.s_addr = sval->orig_dst_ip;
                    *(volatile int *)&ctx->optlen = sizeof(struct sockaddr_in);
                    ctx->retval = 0;
                    return 1;
                }
            }
        }
    }
    return 1;
}

char _license[] SEC("license") = "GPL";
