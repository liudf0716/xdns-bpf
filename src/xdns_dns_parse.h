#ifndef _XDNS_DNS_PARSE_H_
#define _XDNS_DNS_PARSE_H_

#include <linux/types.h>
#include "xdns_bpf.h"

#define XDNS_MAX_DNS_NAME_LEN 128
#define XDNS_MAX_DNS_PKT_OFF  1500

static inline __u32 xdns_be32_to_cpu(__u32 v)
{
#if defined(__BYTE_ORDER__) && defined(__ORDER_LITTLE_ENDIAN__) && \
    (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
    return __builtin_bswap32(v);
#else
    return v;
#endif
}

/* Return 1 if ip_be (network byte order) is non-routable (this-net, loopback,
 * link-local, multicast/reserved/broadcast) or belongs to one of the configured
 * local xkcptun proxy endpoints. Allows RFC1918 so static tunnel CIDRs can match.
 */
static inline int xdns_is_unroutable_or_self_ipv4(__u32 ip_be, const struct xdns_config *cfg)
{
    __u32 h = xdns_be32_to_cpu(ip_be);

    /* 0.0.0.0/8 ("this" network) */
    if ((h & 0xFF000000U) == 0x00000000U)
        return 1;
    /* 127.0.0.0/8 (loopback) */
    if ((h & 0xFF000000U) == 0x7F000000U)
        return 1;
    /* 169.254.0.0/16 (link-local) */
    if ((h & 0xFFFF0000U) == 0xA9FE0000U)
        return 1;
    /* 224.0.0.0/4 (multicast) and 240.0.0.0/4 (reserved + 255.255.255.255) */
    if ((h & 0xE0000000U) == 0xE0000000U)
        return 1;

    if (cfg) {
        if (cfg->xkcp_dns_ip && ip_be == cfg->xkcp_dns_ip)
            return 1;
        if (cfg->xkcp_tcp_ip && ip_be == cfg->xkcp_tcp_ip)
            return 1;
        if (cfg->xkcp_udp_ip && ip_be == cfg->xkcp_udp_ip)
            return 1;
    }
    return 0;
}

/* Return 1 if ip_be (network byte order) is non-global/reserved (including
 * RFC1918 private space and RFC6598 CGNAT, to block DNS rebinding) or belongs
 * to a proxy endpoint.
 */
static inline int xdns_is_bogon_or_self_ipv4(__u32 ip_be, const struct xdns_config *cfg)
{
    if (xdns_is_unroutable_or_self_ipv4(ip_be, cfg))
        return 1;

    __u32 h = xdns_be32_to_cpu(ip_be);

    /* 10.0.0.0/8 (RFC 1918) */
    if ((h & 0xFF000000U) == 0x0A000000U)
        return 1;
    /* 100.64.0.0/10 (RFC 6598 CGNAT) */
    if ((h & 0xFFC00000U) == 0x64400000U)
        return 1;
    /* 172.16.0.0/12 (RFC 1918) */
    if ((h & 0xFFF00000U) == 0xAC100000U)
        return 1;
    /* 192.168.0.0/16 (RFC 1918) */
    if ((h & 0xFFFF0000U) == 0xC0A80000U)
        return 1;

    return 0;
}

/* Return 1 if an xdns_ip_set entry should route through the tunnel:
 * - Never allow unroutable/loopback/multicast or local proxy self-IPs;
 * - Permanent static entries (expire_ts == UINT64_MAX) allow RFC1918/CGNAT;
 * - Dynamic DNS-learned entries (expire_ts < UINT64_MAX) reject RFC1918/CGNAT.
 */
static inline int xdns_allow_ip_set_entry(__u32 dst_ip, __u64 expire_ts, __u64 now,
                                          const struct xdns_config *cfg)
{
    if (xdns_is_unroutable_or_self_ipv4(dst_ip, cfg))
        return 0;
    if (now >= expire_ts)
        return 0;
    if (expire_ts == 0xFFFFFFFFFFFFFFFFULL)
        return 1;
    return !xdns_is_bogon_or_self_ipv4(dst_ip, cfg);
}

/* Parse a DNS wire QNAME starting at qname_off (relative to data), computing
 * FNV-1a hashes for the full name and up to 3 trailing label suffixes
 * (h_sub3, h_sub2, h_sub1). Returns 1 on valid NUL-terminated QNAME within
 * XDNS_MAX_DNS_NAME_LEN bytes and sets *qtype_off_out to the offset of QTYPE.
 */
static inline int xdns_parse_qname_hashes(const unsigned char *data,
                                          const unsigned char *data_end,
                                          __u32 qname_off,
                                          __u64 *h_full_out,
                                          __u64 *h_sub3_out,
                                          __u64 *h_sub2_out,
                                          __u64 *h_sub1_out,
                                          __u32 *qtype_off_out)
{
    if (qname_off > 128U)
        return 0;

    __u64 h_full = XDNS_FNV1A_64_OFFSET;
    __u64 h_sub1 = 0;
    __u64 h_sub2 = 0;
    __u64 h_sub3 = 0;
    unsigned char label_rem = 0;
    int started = 0;

    for (int i = 0; i < XDNS_MAX_DNS_NAME_LEN; i++) {
        const unsigned char *ptr = data + qname_off + (__u32)i;
        if ((const void *)(ptr + 1) > (const void *)data_end)
            return 0;

        unsigned char c = *ptr;
        if (label_rem == 0) {
            if (c == 0) {
                if (!started)
                    return 0;
                *h_full_out = h_full;
                *h_sub3_out = h_sub3;
                *h_sub2_out = h_sub2;
                *h_sub1_out = h_sub1;
                *qtype_off_out = qname_off + (__u32)i + 1U;
                return 1;
            }
            if ((c & 0xC0) != 0 || c > 63)
                return 0;

            if (!started) {
                started = 1;
            } else {
                h_sub3 = h_sub2;
                h_sub2 = h_sub1;
                h_sub1 = XDNS_FNV1A_64_OFFSET;
                h_full ^= '.';
                h_full *= XDNS_FNV1A_64_PRIME;
                if (h_sub2) {
                    h_sub2 ^= '.';
                    h_sub2 *= XDNS_FNV1A_64_PRIME;
                }
                if (h_sub3) {
                    h_sub3 ^= '.';
                    h_sub3 *= XDNS_FNV1A_64_PRIME;
                }
            }
            label_rem = c;
            continue;
        }

        label_rem--;
        if (c == 0)
            return 0;
        if (c >= 'A' && c <= 'Z')
            c += ('a' - 'A');

        h_full ^= c;
        h_full *= XDNS_FNV1A_64_PRIME;
        if (h_sub1) {
            h_sub1 ^= c;
            h_sub1 *= XDNS_FNV1A_64_PRIME;
        }
        if (h_sub2) {
            h_sub2 ^= c;
            h_sub2 *= XDNS_FNV1A_64_PRIME;
        }
        if (h_sub3) {
            h_sub3 ^= c;
            h_sub3 *= XDNS_FNV1A_64_PRIME;
        }
    }

    return 0;
}

/* Skip a DNS wire NAME (uncompressed labels, compression pointer 0xC0xx,
 * labels ending with a compression pointer, or root 0x00).
 */
static inline int xdns_skip_dns_name(const unsigned char *data,
                                     const unsigned char *data_end,
                                     __u32 *off_io)
{
    __u32 off = *off_io;

    for (int step = 0; step < 64; step++) {
        if (off > XDNS_MAX_DNS_PKT_OFF)
            return 0;
        const unsigned char *p = data + off;
        if ((const void *)(p + 1) > (const void *)data_end)
            return 0;

        unsigned char l = *p;
        if (l == 0) {
            *off_io = off + 1U;
            return 1;
        }
        if ((l & 0xC0) == 0xC0) {
            if ((const void *)(p + 2) > (const void *)data_end)
                return 0;
            *off_io = off + 2U;
            return 1;
        }
        if (l > 63)
            return 0;

        off += 1U + (__u32)l;
    }
    return 0;
}

/* Locate the offset of the Answer section immediately following DNS Question(s). */
static inline int xdns_dns_answers_start(const unsigned char *data,
                                         const unsigned char *data_end,
                                         __u32 dns_off,
                                         __u16 qdcount,
                                         __u32 *off_out)
{
    if (dns_off > 128U || qdcount > 2U)
        return 0;

    __u32 off = dns_off + 12U;
    for (int q = 0; q < 2; q++) {
        if ((__u16)q >= qdcount)
            break;
        if (!xdns_skip_dns_name(data, data_end, &off))
            return 0;
        off += 4U; /* QTYPE (2) + QCLASS (2) */
        if (off > XDNS_MAX_DNS_PKT_OFF)
            return 0;
        if ((const void *)(data + off) > (const void *)data_end)
            return 0;
    }

    *off_out = off;
    return 1;
}

/* Parse one DNS Answer RR at *off_io and advance *off_io to the next RR.
 * Returns 1 on valid RR (setting *ans_ip_out in network byte order when
 * atype == 1 && rdlen == 4, else 0), or 0 on truncated/malformed RR.
 */
static inline int xdns_next_answer_rr(const unsigned char *data,
                                      const unsigned char *data_end,
                                      __u32 *off_io,
                                      __u16 *atype_out,
                                      __u32 *attl_out,
                                      __u16 *rdlen_out,
                                      __u32 *ans_ip_out)
{
    __u32 off = *off_io;
    if (!xdns_skip_dns_name(data, data_end, &off))
        return 0;
    if (off > XDNS_MAX_DNS_PKT_OFF)
        return 0;

    const unsigned char *rr = data + off;
    if ((const void *)(rr + 10) > (const void *)data_end)
        return 0;

    __u16 atype = ((__u16)rr[0] << 8) | (__u16)rr[1];
    __u32 attl = ((__u32)rr[4] << 24) | ((__u32)rr[5] << 16) |
                 ((__u32)rr[6] << 8) | (__u32)rr[7];
    __u16 rdlen = ((__u16)rr[8] << 8) | (__u16)rr[9];

    __u32 ans_ip = 0;
    if (atype == 1 && rdlen == 4) {
        if ((const void *)(rr + 14) > (const void *)data_end)
            return 0;
        __builtin_memcpy(&ans_ip, rr + 10, 4);
    }

    if (rdlen > 255U)
        return 0;
    off += 10U + (__u32)(rdlen & 0xffU);
    if (off > XDNS_MAX_DNS_PKT_OFF)
        return 0;
    if ((const void *)(data + off) > (const void *)data_end)
        return 0;

    *off_io = off;
    *atype_out = atype;
    *attl_out = attl;
    *rdlen_out = rdlen;
    *ans_ip_out = ans_ip;
    return 1;
}

#endif /* _XDNS_DNS_PARSE_H_ */
