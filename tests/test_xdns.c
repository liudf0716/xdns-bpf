#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <assert.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/bpf.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "xdns_bpf.h"
#include "xdns_hash.h"
#include "xdns_dns_parse.h"

/* ---------- ABI Layout Static Assertions ---------- */
_Static_assert(XDNS_MAX_DNS_ANSWERS == 8, "XDNS_MAX_DNS_ANSWERS must be 8");
_Static_assert(sizeof(struct xdns_session_key) == 8, "xdns_session_key size");
_Static_assert(sizeof(struct xdns_session_val) == 24, "xdns_session_val size");
_Static_assert(offsetof(struct xdns_session_val, orig_dst_ip) == 0, "offset orig_dst_ip");
_Static_assert(offsetof(struct xdns_session_val, orig_dst_port) == 4, "offset orig_dst_port");
_Static_assert(offsetof(struct xdns_session_val, pad) == 6, "offset pad");
_Static_assert(offsetof(struct xdns_session_val, timestamp) == 8, "offset timestamp");
_Static_assert(offsetof(struct xdns_session_val, name_hash) == 16, "offset name_hash");

_Static_assert(sizeof(struct xdns_tcp_session_key) == 8, "xdns_tcp_session_key size");
_Static_assert(sizeof(struct xdns_tcp_session_val) == 48, "xdns_tcp_session_val size");
_Static_assert(offsetof(struct xdns_tcp_session_val, orig_dst_ip) == 0, "tcp orig_dst_ip");
_Static_assert(offsetof(struct xdns_tcp_session_val, orig_dst_port) == 4, "tcp orig_dst_port");
_Static_assert(offsetof(struct xdns_tcp_session_val, pad) == 6, "tcp pad");
_Static_assert(offsetof(struct xdns_tcp_session_val, timestamp) == 8, "tcp timestamp");
_Static_assert(offsetof(struct xdns_tcp_session_val, packets) == 16, "tcp packets");
_Static_assert(offsetof(struct xdns_tcp_session_val, bytes) == 24, "tcp bytes");
_Static_assert(offsetof(struct xdns_tcp_session_val, cur_s_bytes) == 32, "tcp cur_s_bytes");
_Static_assert(offsetof(struct xdns_tcp_session_val, prev_s_bytes) == 36, "tcp prev_s_bytes");
_Static_assert(offsetof(struct xdns_tcp_session_val, est_slot) == 40, "tcp est_slot");
_Static_assert(offsetof(struct xdns_tcp_session_val, reserved) == 44, "tcp reserved");

_Static_assert(sizeof(struct xdns_udp_5tuple_key) == 12, "xdns_udp_5tuple_key size");
_Static_assert(sizeof(struct xdns_udp_nat_val) == 24, "xdns_udp_nat_val size");
_Static_assert(sizeof(struct xdns_cidr_key) == 8, "xdns_cidr_key size");
_Static_assert(sizeof(struct xdns_cookie_val) == 8, "xdns_cookie_val size");

_Static_assert(sizeof(struct xdns_config) == 28, "xdns_config size");
_Static_assert(offsetof(struct xdns_config, xkcp_dns_ip) == 0, "cfg dns_ip");
_Static_assert(offsetof(struct xdns_config, xkcp_dns_port) == 4, "cfg dns_port");
_Static_assert(offsetof(struct xdns_config, dns_pad) == 6, "cfg dns_pad");
_Static_assert(offsetof(struct xdns_config, xkcp_tcp_ip) == 8, "cfg tcp_ip");
_Static_assert(offsetof(struct xdns_config, xkcp_tcp_port) == 12, "cfg tcp_port");
_Static_assert(offsetof(struct xdns_config, tcp_pad) == 14, "cfg tcp_pad");
_Static_assert(offsetof(struct xdns_config, enabled) == 16, "cfg enabled");
_Static_assert(offsetof(struct xdns_config, xkcp_udp_ip) == 20, "cfg udp_ip");
_Static_assert(offsetof(struct xdns_config, xkcp_udp_port) == 24, "cfg udp_port");
_Static_assert(offsetof(struct xdns_config, udp_pad) == 26, "cfg udp_pad");

_Static_assert(sizeof(struct xdns_stats) == 72, "xdns_stats size");
_Static_assert(sizeof(struct xdns_ip_traffic) == 24, "xdns_ip_traffic size");
_Static_assert(sizeof(struct xdns_ip_name) == 8, "xdns_ip_name size");

/* ---------- Realloc hook for testing OOM capacity invariance ---------- */
static void *real_realloc(void *ptr, size_t size)
{
    return realloc(ptr, size);
}

static int g_fail_realloc = 0;

static void *test_realloc(void *ptr, size_t size)
{
    if (g_fail_realloc)
        return NULL;
    return real_realloc(ptr, size);
}

#define realloc test_realloc
#define XDNS_CTL_TESTING 1
#define XDNS_CTL_TEST_MOCK_BPF 1

#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#endif
#include "../src/xdns_ctl.c"
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif

/* ---------- In-Memory Mock BPF Map Engine ---------- */
enum mock_map_id {
    MAP_NONE = 0,
    MAP_DOMAINS,
    MAP_IP_SET,
    MAP_IP_NAME,
    MAP_IP_TRAFFIC,
    MAP_CIDR_SET,
    MAP_CONFIG,
    MAP_STATS,
    MAP_TCP_SESSIONS,
};

#define MAX_MOCK_FDS 64
static enum mock_map_id g_fd_map[MAX_MOCK_FDS];

static char g_opened_paths[16][256];
static int g_opened_path_count = 0;
static int g_tc_globals_available = 1;

struct mock_ip_ent {
    __u32 key;
    __u64 expire_ts;
    int used;
};

struct mock_cidr_ent {
    struct xdns_cidr_key key;
    __u8 val;
    int used;
};

#define MOCK_CAP 256
static struct mock_ip_ent g_ip_map[MOCK_CAP];
static struct mock_cidr_ent g_cidr_map[MOCK_CAP];
static struct xdns_config g_cfg_map;
static int g_cfg_written = 0;
static __u32 g_fake_max_entries_override = 0;
static int g_infinite_get_next_key = 0;

static void mock_reset(void)
{
    memset(g_fd_map, 0, sizeof(g_fd_map));
    memset(g_opened_paths, 0, sizeof(g_opened_paths));
    g_opened_path_count = 0;
    g_tc_globals_available = 1;
    memset(g_ip_map, 0, sizeof(g_ip_map));
    memset(g_cidr_map, 0, sizeof(g_cidr_map));
    memset(&g_cfg_map, 0, sizeof(g_cfg_map));
    g_cfg_written = 0;
    g_fake_max_entries_override = 0;
    g_infinite_get_next_key = 0;
    g_fail_realloc = 0;
}

static enum mock_map_id path_to_map_id(const char *p)
{
    if (strstr(p, "xdns_domains")) return MAP_DOMAINS;
    if (strstr(p, "xdns_ip_set")) return MAP_IP_SET;
    if (strstr(p, "xdns_ip_name")) return MAP_IP_NAME;
    if (strstr(p, "xdns_ip_traffic")) return MAP_IP_TRAFFIC;
    if (strstr(p, "xdns_cidr_set")) return MAP_CIDR_SET;
    if (strstr(p, "xdns_config_map")) return MAP_CONFIG;
    if (strstr(p, "xdns_stats_map")) return MAP_STATS;
    if (strstr(p, "xdns_tcp_sessions")) return MAP_TCP_SESSIONS;
    return MAP_NONE;
}

static int bpf_sys(int cmd, union bpf_attr *attr)
{
    if (cmd == BPF_OBJ_GET) {
        const char *p = (const char *)(uintptr_t)attr->pathname;
        if (g_opened_path_count < 16) {
            snprintf(g_opened_paths[g_opened_path_count++], 256, "%s", p);
        }
        if (strncmp(p, "/sys/fs/bpf/tc/globals/", 23) == 0 && !g_tc_globals_available) {
            errno = ENOENT;
            return -1;
        }
        enum mock_map_id mid = path_to_map_id(p);
        if (mid == MAP_NONE) {
            errno = ENOENT;
            return -1;
        }
        int fd = open("/dev/null", O_RDONLY);
        assert(fd >= 0 && fd < MAX_MOCK_FDS);
        g_fd_map[fd] = mid;
        return fd;
    }

    int fd = (int)attr->map_fd;
    if (cmd == BPF_OBJ_GET_INFO_BY_FD) {
        fd = (int)attr->info.bpf_fd;
        if (fd < 0 || fd >= MAX_MOCK_FDS || g_fd_map[fd] == MAP_NONE) {
            errno = EBADF;
            return -1;
        }
        struct bpf_map_info *info = (struct bpf_map_info *)(uintptr_t)attr->info.info;
        memset(info, 0, sizeof(*info));
        if (g_fake_max_entries_override > 0) {
            info->max_entries = g_fake_max_entries_override;
        } else if (g_fd_map[fd] == MAP_CIDR_SET) {
            info->max_entries = 512;
        } else if (g_fd_map[fd] == MAP_IP_SET) {
            info->max_entries = 32768;
        } else {
            info->max_entries = 1024;
        }
        return 0;
    }

    if (fd < 0 || fd >= MAX_MOCK_FDS || g_fd_map[fd] == MAP_NONE) {
        errno = EBADF;
        return -1;
    }
    enum mock_map_id mid = g_fd_map[fd];

    if (mid == MAP_CONFIG) {
        if (cmd == BPF_MAP_UPDATE_ELEM) {
            const struct xdns_config *v = (const struct xdns_config *)(uintptr_t)attr->value;
            g_cfg_map = *v;
            g_cfg_written = 1;
            return 0;
        }
        if (cmd == BPF_MAP_LOOKUP_ELEM) {
            struct xdns_config *v = (struct xdns_config *)(uintptr_t)attr->value;
            *v = g_cfg_map;
            return 0;
        }
    }

    if (mid == MAP_STATS) {
        if (cmd == BPF_MAP_LOOKUP_ELEM) {
            long ncpus = get_possible_cpus();
            struct xdns_stats *arr = (struct xdns_stats *)(uintptr_t)attr->value;
            for (long i = 0; i < ncpus; i++) {
                memset(&arr[i], 0, sizeof(arr[i]));
                arr[i].dns_queries_proxied = 10;
                arr[i].dns_answers_learned = 5;
                arr[i].tcp_connections = 2;
            }
            return 0;
        }
    }

    if (mid == MAP_TCP_SESSIONS) {
        if (cmd == BPF_MAP_GET_NEXT_KEY) {
            if (g_infinite_get_next_key) {
                struct xdns_tcp_session_key *nk = (struct xdns_tcp_session_key *)(uintptr_t)attr->next_key;
                nk->client_ip = htonl(0xC0A8080AU);
                nk->client_port = htons(54321);
                nk->pad = 0;
                return 0;
            }
            errno = ENOENT;
            return -1;
        }
        if (cmd == BPF_MAP_LOOKUP_ELEM) {
            struct xdns_tcp_session_val *v = (struct xdns_tcp_session_val *)(uintptr_t)attr->value;
            memset(v, 0, sizeof(*v));
            v->orig_dst_ip = htonl(0x01010101U);
            v->orig_dst_port = htons(443);
            v->bytes = 1024;
            return 0;
        }
    }

    if (mid == MAP_IP_NAME || mid == MAP_IP_TRAFFIC) {
        if (cmd == BPF_MAP_UPDATE_ELEM || cmd == BPF_MAP_DELETE_ELEM)
            return 0;
        errno = ENOENT;
        return -1;
    }

    if (mid == MAP_IP_SET) {
        if (cmd == BPF_MAP_UPDATE_ELEM) {
            __u32 k = *(__u32 *)(uintptr_t)attr->key;
            __u64 v = *(__u64 *)(uintptr_t)attr->value;
            for (int i = 0; i < MOCK_CAP; i++) {
                if (g_ip_map[i].used && g_ip_map[i].key == k) {
                    g_ip_map[i].expire_ts = v;
                    return 0;
                }
            }
            for (int i = 0; i < MOCK_CAP; i++) {
                if (!g_ip_map[i].used) {
                    g_ip_map[i].used = 1;
                    g_ip_map[i].key = k;
                    g_ip_map[i].expire_ts = v;
                    return 0;
                }
            }
            errno = ENOSPC;
            return -1;
        }
        if (cmd == BPF_MAP_LOOKUP_ELEM) {
            __u32 k = *(__u32 *)(uintptr_t)attr->key;
            for (int i = 0; i < MOCK_CAP; i++) {
                if (g_ip_map[i].used && g_ip_map[i].key == k) {
                    *(__u64 *)(uintptr_t)attr->value = g_ip_map[i].expire_ts;
                    return 0;
                }
            }
            errno = ENOENT;
            return -1;
        }
        if (cmd == BPF_MAP_DELETE_ELEM) {
            __u32 k = *(__u32 *)(uintptr_t)attr->key;
            for (int i = 0; i < MOCK_CAP; i++) {
                if (g_ip_map[i].used && g_ip_map[i].key == k) {
                    g_ip_map[i].used = 0;
                    return 0;
                }
            }
            errno = ENOENT;
            return -1;
        }
        if (cmd == BPF_MAP_GET_NEXT_KEY) {
            if (g_infinite_get_next_key) {
                *(__u32 *)(uintptr_t)attr->next_key = htonl(0x01010101U);
                return 0;
            }
            const __u32 *cur = (const __u32 *)(uintptr_t)attr->key;
            int start = 0;
            if (cur) {
                start = MOCK_CAP;
                for (int i = 0; i < MOCK_CAP; i++) {
                    if (g_ip_map[i].used && g_ip_map[i].key == *cur) {
                        start = i + 1;
                        break;
                    }
                }
            }
            for (int i = start; i < MOCK_CAP; i++) {
                if (g_ip_map[i].used) {
                    *(__u32 *)(uintptr_t)attr->next_key = g_ip_map[i].key;
                    return 0;
                }
            }
            errno = ENOENT;
            return -1;
        }
    }

    if (mid == MAP_CIDR_SET) {
        if (cmd == BPF_MAP_UPDATE_ELEM) {
            const struct xdns_cidr_key *k = (const struct xdns_cidr_key *)(uintptr_t)attr->key;
            __u8 v = *(__u8 *)(uintptr_t)attr->value;
            for (int i = 0; i < MOCK_CAP; i++) {
                if (g_cidr_map[i].used &&
                    g_cidr_map[i].key.prefixlen == k->prefixlen &&
                    g_cidr_map[i].key.addr == k->addr) {
                    g_cidr_map[i].val = v;
                    return 0;
                }
            }
            for (int i = 0; i < MOCK_CAP; i++) {
                if (!g_cidr_map[i].used) {
                    g_cidr_map[i].used = 1;
                    g_cidr_map[i].key = *k;
                    g_cidr_map[i].val = v;
                    return 0;
                }
            }
            errno = ENOSPC;
            return -1;
        }
        if (cmd == BPF_MAP_LOOKUP_ELEM) {
            const struct xdns_cidr_key *k = (const struct xdns_cidr_key *)(uintptr_t)attr->key;
            for (int i = 0; i < MOCK_CAP; i++) {
                if (g_cidr_map[i].used &&
                    g_cidr_map[i].key.prefixlen == k->prefixlen &&
                    g_cidr_map[i].key.addr == k->addr) {
                    *(__u8 *)(uintptr_t)attr->value = g_cidr_map[i].val;
                    return 0;
                }
            }
            errno = ENOENT;
            return -1;
        }
        if (cmd == BPF_MAP_DELETE_ELEM) {
            const struct xdns_cidr_key *k = (const struct xdns_cidr_key *)(uintptr_t)attr->key;
            for (int i = 0; i < MOCK_CAP; i++) {
                if (g_cidr_map[i].used &&
                    g_cidr_map[i].key.prefixlen == k->prefixlen &&
                    g_cidr_map[i].key.addr == k->addr) {
                    g_cidr_map[i].used = 0;
                    return 0;
                }
            }
            errno = ENOENT;
            return -1;
        }
        if (cmd == BPF_MAP_GET_NEXT_KEY) {
            const struct xdns_cidr_key *cur = (const struct xdns_cidr_key *)(uintptr_t)attr->key;
            int start = 0;
            if (cur) {
                start = MOCK_CAP;
                for (int i = 0; i < MOCK_CAP; i++) {
                    if (g_cidr_map[i].used &&
                        g_cidr_map[i].key.prefixlen == cur->prefixlen &&
                        g_cidr_map[i].key.addr == cur->addr) {
                        start = i + 1;
                        break;
                    }
                }
            }
            for (int i = start; i < MOCK_CAP; i++) {
                if (g_cidr_map[i].used) {
                    *(struct xdns_cidr_key *)(uintptr_t)attr->next_key = g_cidr_map[i].key;
                    return 0;
                }
            }
            errno = ENOENT;
            return -1;
        }
    }

    errno = ENOSYS;
    return -1;
}

/* ---------- Helper to encode DNS wire QNAME ---------- */
static size_t encode_wire_name(const char *dotname, unsigned char *out, size_t cap)
{
    size_t pos = 0;
    const char *p = dotname;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t len = dot ? (size_t)(dot - p) : strlen(p);
        assert(len > 0 && len <= 63);
        assert(pos + 1 + len + 1 <= cap);
        out[pos++] = (unsigned char)len;
        memcpy(out + pos, p, len);
        pos += len;
        if (!dot)
            break;
        p = dot + 1;
    }
    assert(pos + 1 <= cap);
    out[pos++] = 0;
    return pos;
}

static size_t append_rr(unsigned char *buf, size_t off,
                        const unsigned char *name, size_t name_len,
                        __u16 type, __u16 cls, __u32 ttl,
                        const unsigned char *rdata, __u16 rdlen)
{
    memcpy(buf + off, name, name_len);
    off += name_len;
    buf[off++] = (unsigned char)(type >> 8);
    buf[off++] = (unsigned char)(type & 0xff);
    buf[off++] = (unsigned char)(cls >> 8);
    buf[off++] = (unsigned char)(cls & 0xff);
    buf[off++] = (unsigned char)(ttl >> 24);
    buf[off++] = (unsigned char)(ttl >> 16);
    buf[off++] = (unsigned char)(ttl >> 8);
    buf[off++] = (unsigned char)(ttl & 0xff);
    buf[off++] = (unsigned char)(rdlen >> 8);
    buf[off++] = (unsigned char)(rdlen & 0xff);
    if (rdlen > 0) {
        memcpy(buf + off, rdata, rdlen);
        off += rdlen;
    }
    return off;
}

/* ---------- Test 1: QNAME hashing & suffix matching ---------- */
static void test_qname_hashing(void)
{
    unsigned char pkt[512];
    __u64 h_full = 0, h_sub3 = 0, h_sub2 = 0, h_sub1 = 0;
    __u32 qtype_off = 0;

    /* 1. Digits & hyphens: gvt1.com, 1e100.net, x-ai.com */
    const char *exact_cases[] = { "gvt1.com", "1e100.net", "x-ai.com", "S3-US-West-2.AmazonAWS.COM" };
    const char *exact_lower[] = { "gvt1.com", "1e100.net", "x-ai.com", "s3-us-west-2.amazonaws.com" };
    for (size_t i = 0; i < sizeof(exact_cases) / sizeof(exact_cases[0]); i++) {
        memset(pkt, 0, sizeof(pkt));
        size_t wlen = encode_wire_name(exact_cases[i], pkt + 12, sizeof(pkt) - 12);
        assert(xdns_parse_qname_hashes(pkt, pkt + 12 + wlen, 12,
                                       &h_full, &h_sub3, &h_sub2, &h_sub1, &qtype_off) == 1);
        assert(h_full == xdns_hash_domain(exact_lower[i]));
        assert(qtype_off == 12 + wlen);
    }

    /* 2. 2-label & 3-label suffix slots: www.google.com.hk & a.b.bbc.co.uk */
    memset(pkt, 0, sizeof(pkt));
    size_t wlen = encode_wire_name("www.google.com.hk", pkt + 12, sizeof(pkt) - 12);
    assert(xdns_parse_qname_hashes(pkt, pkt + 12 + wlen, 12,
                                   &h_full, &h_sub3, &h_sub2, &h_sub1, &qtype_off) == 1);
    assert(h_full == xdns_hash_domain("www.google.com.hk"));
    assert(h_sub3 == xdns_hash_domain("google.com.hk"));
    assert(h_sub2 == xdns_hash_domain("com.hk"));
    assert(h_sub1 == xdns_hash_domain("hk"));

    memset(pkt, 0, sizeof(pkt));
    wlen = encode_wire_name("a.b.bbc.co.uk", pkt + 12, sizeof(pkt) - 12);
    assert(xdns_parse_qname_hashes(pkt, pkt + 12 + wlen, 12,
                                   &h_full, &h_sub3, &h_sub2, &h_sub1, &qtype_off) == 1);
    assert(h_full == xdns_hash_domain("a.b.bbc.co.uk"));
    assert(h_sub3 == xdns_hash_domain("bbc.co.uk"));
    assert(h_sub2 == xdns_hash_domain("co.uk"));
    assert(h_sub1 == xdns_hash_domain("uk"));

    /* 3. Long QNAME > 64 bytes (e.g. 95-byte wire QNAME under 128B limit) */
    const char *long_dom =
        "very-long-cdn-edge-node-0123456789.sub1234567890.raw.githubusercontent.com";
    memset(pkt, 0, sizeof(pkt));
    wlen = encode_wire_name(long_dom, pkt + 12, sizeof(pkt) - 12);
    assert(wlen > 64 && wlen < 128);
    assert(xdns_parse_qname_hashes(pkt, pkt + 12 + wlen, 12,
                                   &h_full, &h_sub3, &h_sub2, &h_sub1, &qtype_off) == 1);
    assert(h_full == xdns_hash_domain(long_dom));
    assert(h_sub2 == xdns_hash_domain("githubusercontent.com"));
    assert(h_sub3 == xdns_hash_domain("raw.githubusercontent.com"));

    /* 4. Exact 128-byte wire QNAME boundary & >128 rejection */
    /* Construct 60 + 1 + 52 + 1 + 12 + 1 + 1 = 128 wire bytes */
    char max_dom[200];
    memset(max_dom, 'a', 60);
    max_dom[60] = '.';
    memset(max_dom + 61, 'b', 52);
    max_dom[113] = '.';
    memcpy(max_dom + 114, "example.com", 12); /* includes NUL -> len 11 */
    wlen = encode_wire_name(max_dom, pkt + 12, sizeof(pkt) - 12);
    assert(wlen == 127);
    assert(xdns_parse_qname_hashes(pkt, pkt + 12 + wlen, 12,
                                   &h_full, &h_sub3, &h_sub2, &h_sub1, &qtype_off) == 1);
    assert(h_sub2 == xdns_hash_domain("example.com"));

    /* 128 bytes wire (NUL at index 127) */
    max_dom[114] = 'x';
    memcpy(max_dom + 114, "xexample.com", 13);
    wlen = encode_wire_name(max_dom, pkt + 12, sizeof(pkt) - 12);
    assert(wlen == 128);
    assert(xdns_parse_qname_hashes(pkt, pkt + 12 + wlen, 12,
                                   &h_full, &h_sub3, &h_sub2, &h_sub1, &qtype_off) == 1);

    /* 129 bytes wire exceeds 128B scan cap -> returns 0 safely */
    memcpy(max_dom + 114, "xxexample.com", 14);
    wlen = encode_wire_name(max_dom, pkt + 12, sizeof(pkt) - 12);
    assert(wlen == 129);
    assert(xdns_parse_qname_hashes(pkt, pkt + 12 + wlen, 12,
                                   &h_full, &h_sub3, &h_sub2, &h_sub1, &qtype_off) == 0);

    /* 5. Malformed QNAME cases */
    unsigned char bad_root[16] = { 0 };
    assert(xdns_parse_qname_hashes(bad_root, bad_root + 16, 12,
                                   &h_full, &h_sub3, &h_sub2, &h_sub1, &qtype_off) == 0);

    unsigned char bad_ptr[16] = { 0 };
    bad_ptr[12] = 0xC0;
    bad_ptr[13] = 0x0C;
    assert(xdns_parse_qname_hashes(bad_ptr, bad_ptr + 16, 12,
                                   &h_full, &h_sub3, &h_sub2, &h_sub1, &qtype_off) == 0);

    unsigned char bad_len[80] = { 0 };
    bad_len[12] = 64;
    assert(xdns_parse_qname_hashes(bad_len, bad_len + 80, 12,
                                   &h_full, &h_sub3, &h_sub2, &h_sub1, &qtype_off) == 0);

    unsigned char bad_nul[20] = { 0 };
    bad_nul[12] = 3;
    bad_nul[13] = 'a';
    bad_nul[14] = 0; /* premature NUL inside label */
    bad_nul[15] = 'c';
    bad_nul[16] = 0;
    assert(xdns_parse_qname_hashes(bad_nul, bad_nul + 20, 12,
                                   &h_full, &h_sub3, &h_sub2, &h_sub1, &qtype_off) == 0);

    printf("[PASS] test_qname_hashing\n");
}

/* ---------- Test 2: DNS Answer parsing (rdlen=128, uncompressed NAME, 8 answers, bogon filter) ---------- */
static void test_dns_answer_parsing(void)
{
    unsigned char pkt[1400];
    memset(pkt, 0, sizeof(pkt));

    /* DNS header at offset 42 (after simulated eth14 + ip20 + udp8) */
    __u32 dns_off = 42;
    size_t off = dns_off + 12;

    /* Question QNAME > 40 bytes (tests removal of 40-byte cap) */
    const char *qname_str = "sub01.sub02.sub03.sub04.long-domain-name-example.org";
    off += encode_wire_name(qname_str, pkt + off, sizeof(pkt) - off);
    assert(off - (dns_off + 12) > 40);
    pkt[off++] = 0x00; pkt[off++] = 0x01; /* QTYPE A */
    pkt[off++] = 0x00; pkt[off++] = 0x01; /* QCLASS IN */

    /* Answer 1: rdlen == 128 TXT record containing a decoy A-like sequence for 9.9.9.9 */
    unsigned char decoy[128];
    memset(decoy, 'A', sizeof(decoy));
    decoy[0] = 0xC0; decoy[1] = 0x0C;
    decoy[2] = 0x00; decoy[3] = 0x01;
    decoy[4] = 0x00; decoy[5] = 0x01;
    decoy[10] = 0x00; decoy[11] = 0x04;
    decoy[12] = 9; decoy[13] = 9; decoy[14] = 9; decoy[15] = 9;
    unsigned char ptr_name[2] = { 0xC0, 0x0C };
    off = append_rr(pkt, off, ptr_name, 2, 16, 1, 300, decoy, 128);

    /* Answer 2: uncompressed Answer NAME + rdlen == 255 HTTPS/TXT record */
    unsigned char uncomp_name[64];
    size_t uncomp_len = encode_wire_name("cdn.example.org", uncomp_name, sizeof(uncomp_name));
    unsigned char long_rdata[255];
    memset(long_rdata, 'B', sizeof(long_rdata));
    off = append_rr(pkt, off, uncomp_name, uncomp_len, 65, 1, 300, long_rdata, 255);

    /* Answer 3..7: 5 CNAMEs (mixed labels + compression pointer) */
    unsigned char mixed_name[32];
    mixed_name[0] = 3; memcpy(mixed_name + 1, "cdn", 3);
    mixed_name[4] = 0xC0; mixed_name[5] = 0x0C;
    unsigned char cname_rdata[4] = { 0x01, 'a', 0x00 };
    for (int i = 0; i < 5; i++) {
        off = append_rr(pkt, off, mixed_name, 6, 5, 1, 120, cname_rdata, 3);
    }

    /* Answer 8 (index 7, tests XDNS_MAX_DNS_ANSWERS == 8): real A record 1.2.3.4 */
    unsigned char real_ip[4] = { 1, 2, 3, 4 };
    off = append_rr(pkt, off, uncomp_name, uncomp_len, 1, 1, 600, real_ip, 4);

    __u32 cur = 0;
    assert(xdns_dns_answers_start(pkt, pkt + off, dns_off, 1, &cur) == 1);

    __u32 learned_ips[XDNS_MAX_DNS_ANSWERS];
    int nlearned = 0;
    for (int a = 0; a < XDNS_MAX_DNS_ANSWERS; a++) {
        __u16 atype = 0, rdlen = 0;
        __u32 attl = 0, ans_ip = 0;
        assert(xdns_next_answer_rr(pkt, pkt + off, &cur, &atype, &attl, &rdlen, &ans_ip) == 1);
        if (atype == 1 && rdlen == 4) {
            learned_ips[nlearned++] = ans_ip;
        }
    }
    assert(cur == off);
    assert(nlearned == 1);
    assert(learned_ips[0] == htonl(0x01020304U));

    /* Test rdlen == 256 rejects cleanly */
    unsigned char big_pkt[512];
    memset(big_pkt, 0, sizeof(big_pkt));
    size_t boff = dns_off + 12;
    boff += encode_wire_name("a.com", big_pkt + boff, sizeof(big_pkt) - boff);
    big_pkt[boff++] = 0; big_pkt[boff++] = 1;
    big_pkt[boff++] = 0; big_pkt[boff++] = 1;
    unsigned char dummy256[256];
    memset(dummy256, 0, sizeof(dummy256));
    boff = append_rr(big_pkt, boff, ptr_name, 2, 16, 1, 60, dummy256, 256);
    cur = 0;
    assert(xdns_dns_answers_start(big_pkt, big_pkt + boff, dns_off, 1, &cur) == 1);
    __u16 atype = 0, rdlen = 0;
    __u32 attl = 0, ans_ip = 0;
    assert(xdns_next_answer_rr(big_pkt, big_pkt + boff, &cur, &atype, &attl, &rdlen, &ans_ip) == 0);

    /* Test bogon/self IP filter */
    struct xdns_config cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.xkcp_dns_ip = htonl(0x64400001U); /* 100.64.0.1 */
    cfg.xkcp_tcp_ip = htonl(0x64400002U); /* 100.64.0.2 */
    cfg.xkcp_udp_ip = htonl(0x64400003U); /* 100.64.0.3 */

    assert(xdns_is_bogon_or_self_ipv4(htonl(0x00000000U), &cfg) == 1); /* 0.0.0.0 */
    assert(xdns_is_bogon_or_self_ipv4(htonl(0x00010203U), &cfg) == 1); /* 0.1.2.3 */
    assert(xdns_is_bogon_or_self_ipv4(htonl(0x0A000001U), &cfg) == 1); /* 10.0.0.1 */
    assert(xdns_is_bogon_or_self_ipv4(htonl(0x64400102U), &cfg) == 1); /* 100.64.1.2 (CGNAT) */
    assert(xdns_is_bogon_or_self_ipv4(htonl(0x647FFFFEU), &cfg) == 1); /* 100.127.255.254 (CGNAT end) */
    assert(xdns_is_bogon_or_self_ipv4(htonl(0x64800001U), &cfg) == 0); /* 100.128.0.1 (public) */
    assert(xdns_is_bogon_or_self_ipv4(htonl(0x7F000001U), &cfg) == 1); /* 127.0.0.1 */
    assert(xdns_is_bogon_or_self_ipv4(htonl(0xA9FE0101U), &cfg) == 1); /* 169.254.1.1 */
    assert(xdns_is_bogon_or_self_ipv4(htonl(0xAC100001U), &cfg) == 1); /* 172.16.0.1 */
    assert(xdns_is_bogon_or_self_ipv4(htonl(0xC0A80101U), &cfg) == 1); /* 192.168.1.1 */
    assert(xdns_is_bogon_or_self_ipv4(htonl(0xE00000FB),  &cfg) == 1); /* 224.0.0.251 */
    assert(xdns_is_bogon_or_self_ipv4(htonl(0xFFFFFFFFU), &cfg) == 1); /* 255.255.255.255 */
    assert(xdns_is_bogon_or_self_ipv4(cfg.xkcp_dns_ip, &cfg) == 1);
    assert(xdns_is_bogon_or_self_ipv4(cfg.xkcp_tcp_ip, &cfg) == 1);
    assert(xdns_is_bogon_or_self_ipv4(cfg.xkcp_udp_ip, &cfg) == 1);
    assert(xdns_is_bogon_or_self_ipv4(htonl(0x01010101U), &cfg) == 0); /* 1.1.1.1 */
    assert(xdns_is_bogon_or_self_ipv4(htonl(0x08080808U), &cfg) == 0); /* 8.8.8.8 */
    assert(xdns_is_bogon_or_self_ipv4(htonl(0x8C527104U), &cfg) == 0); /* 140.82.113.4 */

    /* Static CIDR filter: RFC1918 subnets allowed unless equal to local proxy self-IP */
    assert(xdns_is_unroutable_or_self_ipv4(htonl(0x0A080001U), &cfg) == 0); /* 10.8.0.1 */
    assert(xdns_is_unroutable_or_self_ipv4(htonl(0xAC100001U), &cfg) == 0); /* 172.16.0.1 */
    assert(xdns_is_unroutable_or_self_ipv4(htonl(0xC0A80101U), &cfg) == 0); /* 192.168.1.1 */
    assert(xdns_is_unroutable_or_self_ipv4(htonl(0x7F000001U), &cfg) == 1); /* 127.0.0.1 */
    assert(xdns_is_unroutable_or_self_ipv4(htonl(0x00000001U), &cfg) == 1); /* 0.0.0.1 */
    assert(xdns_is_unroutable_or_self_ipv4(htonl(0xA9FE0101U), &cfg) == 1); /* 169.254.1.1 */
    assert(xdns_is_unroutable_or_self_ipv4(htonl(0xE00000FB),  &cfg) == 1); /* 224.0.0.251 */
    assert(xdns_is_unroutable_or_self_ipv4(htonl(0xFFFFFFFFU), &cfg) == 1); /* 255.255.255.255 */
    assert(xdns_is_unroutable_or_self_ipv4(cfg.xkcp_dns_ip, &cfg) == 1);
    assert(xdns_is_unroutable_or_self_ipv4(cfg.xkcp_tcp_ip, &cfg) == 1);
    assert(xdns_is_unroutable_or_self_ipv4(cfg.xkcp_udp_ip, &cfg) == 1);

    struct xdns_config lan_proxy_cfg = cfg;
    lan_proxy_cfg.xkcp_tcp_ip = htonl(0xC0A80101U); /* 192.168.1.1 */
    assert(xdns_is_unroutable_or_self_ipv4(htonl(0xC0A80101U), &lan_proxy_cfg) == 1);
    assert(xdns_is_unroutable_or_self_ipv4(htonl(0xC0A80102U), &lan_proxy_cfg) == 0);
    assert(xdns_is_unroutable_or_self_ipv4(htonl(0x64400102U), &cfg) == 0); /* 100.64.1.2 allowed for static */

    /* Single-IP xdns_ip_set gate: permanent static entries allow RFC1918/CGNAT; dynamic TTL entries do not */
    assert(xdns_allow_ip_set_entry(htonl(0x0A080005U), 0xFFFFFFFFFFFFFFFFULL, 1000ULL, &cfg) == 1);
    assert(xdns_allow_ip_set_entry(htonl(0x64400102U), 0xFFFFFFFFFFFFFFFFULL, 1000ULL, &cfg) == 1);
    assert(xdns_allow_ip_set_entry(htonl(0x0A080005U), 5000ULL, 1000ULL, &cfg) == 0);
    assert(xdns_allow_ip_set_entry(htonl(0x64400102U), 5000ULL, 1000ULL, &cfg) == 0);
    assert(xdns_allow_ip_set_entry(htonl(0x08080808U), 5000ULL, 1000ULL, &cfg) == 1);
    assert(xdns_allow_ip_set_entry(htonl(0x08080808U), 5000ULL, 5000ULL, &cfg) == 0);
    assert(xdns_allow_ip_set_entry(htonl(0x7F000001U), 0xFFFFFFFFFFFFFFFFULL, 1000ULL, &cfg) == 0);
    assert(xdns_allow_ip_set_entry(cfg.xkcp_tcp_ip, 0xFFFFFFFFFFFFFFFFULL, 1000ULL, &cfg) == 0);

    printf("[PASS] test_dns_answer_parsing\n");
}

/* ---------- Test 3: CIDR parsing, masking, add/del/load/list, set-config ---------- */
static void test_cidr_and_ctl_commands(void)
{
    mock_reset();

    /* CIDR parsing & host-bit masking (including /0 and /32 without shift UB) */
    struct xdns_cidr_key ck;
    char can[64];
    assert(xdns_parse_cidr("1.1.1.5/24", &ck, can, sizeof(can)) == 0);
    assert(ck.prefixlen == 24);
    assert(ck.addr == htonl(0x01010100U));
    assert(strcmp(can, "1.1.1.0/24") == 0);

    assert(xdns_parse_cidr("192.168.1.200/25", &ck, can, sizeof(can)) == 0);
    assert(ck.prefixlen == 25);
    assert(ck.addr == htonl(0xC0A80180U));
    assert(strcmp(can, "192.168.1.128/25") == 0);

    assert(xdns_parse_cidr("10.20.30.40/0", &ck, can, sizeof(can)) == 0);
    assert(ck.prefixlen == 0 && ck.addr == 0);
    assert(strcmp(can, "0.0.0.0/0") == 0);

    assert(xdns_parse_cidr("8.8.8.8/32", &ck, can, sizeof(can)) == 0);
    assert(ck.prefixlen == 32 && ck.addr == htonl(0x08080808U));
    assert(strcmp(can, "8.8.8.8/32") == 0);

    assert(xdns_parse_cidr("1.1.1.1/33", &ck, can, sizeof(can)) != 0);
    assert(xdns_parse_cidr("1.1.1.1/-1", &ck, can, sizeof(can)) != 0);
    assert(xdns_parse_cidr("1.1.1.1/", &ck, can, sizeof(can)) != 0);
    assert(xdns_parse_cidr("1.1.1.1/24x", &ck, can, sizeof(can)) != 0);
    assert(xdns_parse_cidr("999.1.1.1/24", &ck, can, sizeof(can)) != 0);
    assert(xdns_parse_cidr("/24", &ck, can, sizeof(can)) != 0);

    /* bpf_open_map prefers /sys/fs/bpf/tc/globals first */
    g_tc_globals_available = 1;
    int fd = bpf_open_map("xdns_ip_set");
    assert(fd >= 0);
    close(fd);
    assert(g_opened_path_count == 1);
    assert(strcmp(g_opened_paths[0], "/sys/fs/bpf/tc/globals/xdns_ip_set") == 0);

    g_opened_path_count = 0;
    g_tc_globals_available = 0;
    fd = bpf_open_map("xdns_ip_set");
    assert(fd >= 0);
    close(fd);
    assert(g_opened_path_count == 2);
    assert(strcmp(g_opened_paths[0], "/sys/fs/bpf/tc/globals/xdns_ip_set") == 0);
    assert(strcmp(g_opened_paths[1], "/sys/fs/bpf/xdns_ip_set") == 0);
    g_tc_globals_available = 1;

    /* Temp static_ips file for add-ip / del-ip / load-ips / list-ips / clear-ips */
    char tmp_ips[] = "/tmp/xdns_test_ips_XXXXXX";
    int tfd = mkstemp(tmp_ips);
    assert(tfd >= 0);
    close(tfd);

    /* add-ip with unmasked host bits 1.1.1.5/24 -> stores 1.1.1.0/24 in kernel & file */
    assert(cmd_add_ip("1.1.1.5/24", NULL, tmp_ips) == 0);
    assert(g_cidr_map[0].used == 1);
    assert(g_cidr_map[0].key.prefixlen == 24);
    assert(g_cidr_map[0].key.addr == htonl(0x01010100U));

    /* Adding duplicate 1.1.1.99/24 should not duplicate line in file */
    assert(cmd_add_ip("1.1.1.99/24", "0", tmp_ips) == 0);
    assert(cmd_add_ip("8.8.8.8", NULL, tmp_ips) == 0);

    FILE *fp = fopen(tmp_ips, "r");
    assert(fp != NULL);
    char lines[8][64];
    int nlines = 0;
    while (nlines < 8 && fgets(lines[nlines], sizeof(lines[nlines]), fp))
        nlines++;
    fclose(fp);
    assert(nlines == 2);
    assert(strcmp(lines[0], "1.1.1.0/24\n") == 0);
    assert(strcmp(lines[1], "8.8.8.8\n") == 0);

    /* cmd_list_ips should include both IP and CIDR without crashing */
    assert(cmd_list_ips() == 0);

    /* cmd_del_ip with CIDR removes kernel entry and file line */
    assert(cmd_del_ip("1.1.1.0/24", tmp_ips) == 0);
    int active_cidrs = 0;
    for (int i = 0; i < MOCK_CAP; i++)
        if (g_cidr_map[i].used) active_cidrs++;
    assert(active_cidrs == 0);

    /* Test default CIDR persistence when file == NULL (using an isolated temp CWD) */
    if (access("/etc/xdns/static_ips.txt", F_OK) != 0 && access("/etc/xdns", W_OK) != 0) {
        char old_cwd[PATH_MAX];
        assert(getcwd(old_cwd, sizeof(old_cwd)) != NULL);
        char tmp_dir[] = "/tmp/xdns_test_dir_XXXXXX";
        assert(mkdtemp(tmp_dir) != NULL);
        assert(chdir(tmp_dir) == 0);
        assert(cmd_add_ip("9.9.9.5/24", NULL, NULL) == 0);
        fp = fopen("static_ips.txt", "r");
        assert(fp != NULL);
        char buf[64] = {0};
        assert(fgets(buf, sizeof(buf), fp) != NULL);
        assert(strcmp(buf, "9.9.9.0/24\n") == 0);
        fclose(fp);
        unlink("static_ips.txt");
        assert(chdir(old_cwd) == 0);
        rmdir(tmp_dir);
    }

    /* Reset kernel and rewrite tmp_ips cleanly for load-ips test */
    mock_reset();
    fp = fopen(tmp_ips, "w");
    assert(fp != NULL);
    fprintf(fp, "# test static ips\n9.9.9.5/24\n1.0.0.1\n");
    fclose(fp);

    /* Pre-seed stale static IP 2.2.2.2 and stale CIDR 3.3.3.0/24 in kernel */
    g_ip_map[0].used = 1;
    g_ip_map[0].key = htonl(0x02020202U);
    g_ip_map[0].expire_ts = 0xFFFFFFFFFFFFFFFFULL;
    g_ip_map[1].used = 1;
    g_ip_map[1].key = htonl(0x04040404U);
    g_ip_map[1].expire_ts = 12345ULL; /* dynamic learned IP: must survive load-ips */
    g_cidr_map[0].used = 1;
    g_cidr_map[0].key.prefixlen = 24;
    g_cidr_map[0].key.addr = htonl(0x03030300U);

    assert(cmd_load_ips(tmp_ips) == 0);

    /* Verify 2.2.2.2 removed, 4.4.4.4 kept, 1.0.0.1 added, 3.3.3.0/24 removed, 9.9.9.0/24 added */
    int found_stale_ip = 0, found_dyn_ip = 0, found_new_ip = 0;
    for (int i = 0; i < MOCK_CAP; i++) {
        if (!g_ip_map[i].used) continue;
        if (g_ip_map[i].key == htonl(0x02020202U)) found_stale_ip = 1;
        if (g_ip_map[i].key == htonl(0x04040404U)) found_dyn_ip = 1;
        if (g_ip_map[i].key == htonl(0x01000001U)) found_new_ip = 1;
    }
    assert(!found_stale_ip && found_dyn_ip && found_new_ip);

    int found_stale_cidr = 0, found_new_cidr = 0;
    for (int i = 0; i < MOCK_CAP; i++) {
        if (!g_cidr_map[i].used) continue;
        if (g_cidr_map[i].key.addr == htonl(0x03030300U)) found_stale_cidr = 1;
        if (g_cidr_map[i].key.addr == htonl(0x09090900U) && g_cidr_map[i].key.prefixlen == 24)
            found_new_cidr = 1;
    }
    assert(!found_stale_cidr && found_new_cidr);

    /* cmd_clear_ips removes dynamic 4.4.4.4, keeps static 1.0.0.1 */
    assert(cmd_clear_ips() == 0);
    found_dyn_ip = 0;
    found_new_ip = 0;
    for (int i = 0; i < MOCK_CAP; i++) {
        if (!g_ip_map[i].used) continue;
        if (g_ip_map[i].key == htonl(0x04040404U)) found_dyn_ip = 1;
        if (g_ip_map[i].key == htonl(0x01000001U)) found_new_ip = 1;
    }
    assert(!found_dyn_ip && found_new_ip);

    /* set-config validation */
    assert(cmd_set_config("not_an_ip:5353", "127.0.0.1:12345", 1, NULL) == 1);
    assert(g_cfg_written == 0);
    assert(cmd_set_config("127.0.0.1:5353", "999.999.1.1:12345", 1, NULL) == 1);
    assert(g_cfg_written == 0);
    assert(cmd_set_config("127.0.0.1:0", "127.0.0.1:12345", 1, NULL) == 1);
    assert(cmd_set_config("127.0.0.1:5353", "127.0.0.1:70000", 1, NULL) == 1);
    assert(cmd_set_config("127.0.0.1:5353", "127.0.0.1:12345", 1, "bad_udp:12346") == 1);
    assert(g_cfg_written == 0);

    assert(cmd_set_config("127.0.0.1:5353", "192.168.8.1:12345", 1, "192.168.8.1:12346") == 0);
    assert(g_cfg_written == 1);
    assert(g_cfg_map.xkcp_dns_ip == htonl(0x7F000001U));
    assert(g_cfg_map.xkcp_dns_port == htons(5353));
    assert(g_cfg_map.xkcp_tcp_ip == htonl(0xC0A80801U));
    assert(g_cfg_map.xkcp_tcp_port == htons(12345));
    assert(g_cfg_map.xkcp_udp_ip == htonl(0xC0A80801U));
    assert(g_cfg_map.xkcp_udp_port == htons(12346));
    assert(g_cfg_map.enabled == 1);

    unlink(tmp_ips);
    printf("[PASS] test_cidr_and_ctl_commands\n");
}

/* ---------- Test 4: realloc capacity invariance, PERCPU parser, get_next_key cap ---------- */
static void test_realloc_percpu_and_loop_cap(void)
{
    mock_reset();

    /* 1. xdns_grow_array keeps cap unchanged when realloc fails */
    size_t cap = 4;
    __u32 *arr = malloc(cap * sizeof(__u32));
    assert(arr != NULL);
    for (size_t i = 0; i < cap; i++)
        arr[i] = (__u32)(i + 1);

    g_fail_realloc = 1;
    assert(xdns_grow_array((void **)&arr, &cap, sizeof(__u32)) == -1);
    assert(cap == 4); /* MUST NOT double to 8 on realloc failure */
    for (size_t i = 0; i < cap; i++)
        assert(arr[i] == (__u32)(i + 1));

    g_fail_realloc = 0;
    assert(xdns_grow_array((void **)&arr, &cap, sizeof(__u32)) == 0);
    assert(cap == 8);
    for (size_t i = 0; i < 4; i++)
        assert(arr[i] == (__u32)(i + 1));
    free(arr);

    /* Overflow check */
    size_t huge_cap = SIZE_MAX / sizeof(__u32);
    void *dummy = NULL;
    assert(xdns_grow_array(&dummy, &huge_cap, sizeof(__u32)) == -1);
    assert(huge_cap == SIZE_MAX / sizeof(__u32));

    /* 2. PERCPU possible CPU parser */
    assert(xdns_parse_cpu_possible("0\n") == 1);
    assert(xdns_parse_cpu_possible("0-3\n") == 4);
    assert(xdns_parse_cpu_possible("0-7\n") == 8);
    assert(xdns_parse_cpu_possible("0-3,8-11\n") == 8);
    assert(xdns_parse_cpu_possible("0,2,4-7") == 6);
    assert(xdns_parse_cpu_possible("0-63") == 64);
    assert(xdns_parse_cpu_possible("") == 0);
    assert(xdns_parse_cpu_possible(NULL) == 0);
    assert(xdns_parse_cpu_possible("3-1") == 0);
    assert(xdns_parse_cpu_possible("0-") == 0);
    assert(xdns_parse_cpu_possible("0,") == 0);
    assert(xdns_parse_cpu_possible("abc") == 0);
    assert(get_possible_cpus() >= 1);

    /* 3. get_next_key infinite-loop cap via max_entries */
    g_fake_max_entries_override = 32;
    g_infinite_get_next_key = 1;
    g_ip_map[0].used = 1;
    g_ip_map[0].key = htonl(0x01010101U);
    g_ip_map[0].expire_ts = 100ULL;
    /* Without the max_entries cap, cmd_clear_ips / cmd_list_ips / cmd_list_sessions would hang forever */
    assert(cmd_clear_ips() == 0);
    assert(cmd_list_ips() == 0);
    assert(cmd_list_sessions() == 0);

    /* 4. cmd_stats PERCPU lookup writes all get_possible_cpus() slots safely */
    assert(cmd_stats() == 0);

    /* 5. cmd_host_start safely fails when obj missing (no host /sys/fs/bpf touched) */
    assert(cmd_host_start("/nonexistent/xdns_bpf.o", "/tmp") == 1);

    /* 6. End-to-end OOM realloc failure inside cmd_load_ips (>64 entries) & cmd_clear_ips (>256 entries) */
    char tmp_oom[] = "/tmp/xdns_oom_ips_XXXXXX";
    int ofd = mkstemp(tmp_oom);
    assert(ofd >= 0);
    FILE *ofp = fdopen(ofd, "w");
    assert(ofp != NULL);
    for (int i = 1; i <= 70; i++) {
        fprintf(ofp, "1.2.3.%d\n", i);
    }
    fclose(ofp);
    g_fail_realloc = 1;
    assert(cmd_load_ips(tmp_oom) == 1);
    unlink(tmp_oom);

    mock_reset();
    g_fake_max_entries_override = 300;
    g_infinite_get_next_key = 1;
    g_ip_map[0].used = 1;
    g_ip_map[0].key = htonl(0x01010101U);
    g_ip_map[0].expire_ts = 100ULL;
    g_fail_realloc = 1;
    assert(cmd_clear_ips() == 1);
    g_fail_realloc = 0;

    printf("[PASS] test_realloc_percpu_and_loop_cap\n");
}

static void print_abi_summary(void)
{
    printf("ABI sizeof(xdns_session_key)=%zu sizeof(xdns_session_val)=%zu "
           "[orig_dst_ip=%zu, orig_dst_port=%zu, pad=%zu, timestamp=%zu, name_hash=%zu]\n",
           sizeof(struct xdns_session_key), sizeof(struct xdns_session_val),
           offsetof(struct xdns_session_val, orig_dst_ip),
           offsetof(struct xdns_session_val, orig_dst_port),
           offsetof(struct xdns_session_val, pad),
           offsetof(struct xdns_session_val, timestamp),
           offsetof(struct xdns_session_val, name_hash));
    printf("ABI sizeof(xdns_tcp_session_key)=%zu sizeof(xdns_tcp_session_val)=%zu "
           "[orig_dst_ip=%zu, orig_dst_port=%zu, pad=%zu, timestamp=%zu, packets=%zu, bytes=%zu, cur_s_bytes=%zu, prev_s_bytes=%zu, est_slot=%zu, reserved=%zu]\n",
           sizeof(struct xdns_tcp_session_key), sizeof(struct xdns_tcp_session_val),
           offsetof(struct xdns_tcp_session_val, orig_dst_ip),
           offsetof(struct xdns_tcp_session_val, orig_dst_port),
           offsetof(struct xdns_tcp_session_val, pad),
           offsetof(struct xdns_tcp_session_val, timestamp),
           offsetof(struct xdns_tcp_session_val, packets),
           offsetof(struct xdns_tcp_session_val, bytes),
           offsetof(struct xdns_tcp_session_val, cur_s_bytes),
           offsetof(struct xdns_tcp_session_val, prev_s_bytes),
           offsetof(struct xdns_tcp_session_val, est_slot),
           offsetof(struct xdns_tcp_session_val, reserved));
    printf("ABI sizeof(xdns_udp_5tuple_key)=%zu sizeof(xdns_udp_nat_val)=%zu "
           "[client_ip=%zu, orig_dst_ip=%zu, client_port=%zu, orig_dst_port=%zu, mapped_sport=%zu, pad=%zu, timestamp=%zu]\n",
           sizeof(struct xdns_udp_5tuple_key), sizeof(struct xdns_udp_nat_val),
           offsetof(struct xdns_udp_nat_val, client_ip),
           offsetof(struct xdns_udp_nat_val, orig_dst_ip),
           offsetof(struct xdns_udp_nat_val, client_port),
           offsetof(struct xdns_udp_nat_val, orig_dst_port),
           offsetof(struct xdns_udp_nat_val, mapped_sport),
           offsetof(struct xdns_udp_nat_val, pad),
           offsetof(struct xdns_udp_nat_val, timestamp));
    printf("ABI sizeof(xdns_config)=%zu [dns_ip=%zu, dns_port=%zu, dns_pad=%zu, tcp_ip=%zu, tcp_port=%zu, tcp_pad=%zu, enabled=%zu, udp_ip=%zu, udp_port=%zu, udp_pad=%zu]\n",
           sizeof(struct xdns_config),
           offsetof(struct xdns_config, xkcp_dns_ip),
           offsetof(struct xdns_config, xkcp_dns_port),
           offsetof(struct xdns_config, dns_pad),
           offsetof(struct xdns_config, xkcp_tcp_ip),
           offsetof(struct xdns_config, xkcp_tcp_port),
           offsetof(struct xdns_config, tcp_pad),
           offsetof(struct xdns_config, enabled),
           offsetof(struct xdns_config, xkcp_udp_ip),
           offsetof(struct xdns_config, xkcp_udp_port),
           offsetof(struct xdns_config, udp_pad));
    printf("ABI sizeof(xdns_cidr_key)=%zu sizeof(xdns_cookie_val)=%zu sizeof(xdns_stats)=%zu sizeof(xdns_ip_traffic)=%zu sizeof(xdns_ip_name)=%zu\n",
           sizeof(struct xdns_cidr_key), sizeof(struct xdns_cookie_val),
           sizeof(struct xdns_stats), sizeof(struct xdns_ip_traffic), sizeof(struct xdns_ip_name));
}

int main(void)
{
    print_abi_summary();
    test_qname_hashing();
    test_dns_answer_parsing();
    test_cidr_and_ctl_commands();
    test_realloc_percpu_and_loop_cap();
    printf("All xdns-bpf C unit tests passed!\n");
    return 0;
}
