#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define MAX_BACKENDS 64
#define MAX_CONNS 10240

struct backend {
    __u32 ip;
    __u16 port;
};

struct flow_key {
    __u32 src_ip;
    __u32 dst_ip;
    __u16 src_port;
    __u16 dst_port;
    __u8 protocol;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAX_BACKENDS);
    __type(key, __u32);
    __type(value, struct backend);
} backends SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_CONNS);
    __type(key, struct flow_key);
    __type(value, struct backend);
} conntrack SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} backend_count SEC(".maps");

static __always_inline __u16 csum_fold_helper(__u32 csum) {
    __u32 sum = csum;
    for (int i = 0; i < 4; i++) {
        if (sum >> 16)
            sum = (sum & 0xffff) + (sum >> 16);
    }
    return (__u16)~sum;
}

static __always_inline __u16 ip_csum(struct iphdr *iph) {
    iph->check = 0;
    __u32 csum = 0;
    __u16 *next_iph_u16 = (__u16 *)iph;
    for (int i = 0; i < sizeof(struct iphdr) >> 1; i++) {
        csum += *next_iph_u16++;
    }
    return csum_fold_helper(csum);
}

SEC("xdp")
int xdp_lb_prog(struct xdp_md *ctx) {
    void *data_end = (void *)(long)ctx->data_end;
    void *data = (void *)(long)ctx->data;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;

    if (eth->h_proto != bpf_htons(ETH_P_IP))
        return XDP_PASS;

    struct iphdr *iph = (void *)(eth + 1);
    if ((void *)(iph + 1) > data_end)
        return XDP_PASS;

    struct flow_key key = {0};
    key.src_ip = iph->saddr;
    key.dst_ip = iph->daddr;
    key.protocol = iph->protocol;

    __u16 *src_port_ptr, *dst_port_ptr;
    if (iph->protocol == IPPROTO_TCP) {
        struct tcphdr *th = (void *)(iph + 1);
        if ((void *)(th + 1) > data_end)
            return XDP_PASS;
        key.src_port = th->source;
        key.dst_port = th->dest;
        src_port_ptr = &th->source;
        dst_port_ptr = &th->dest;
    } else if (iph->protocol == IPPROTO_UDP) {
        struct udphdr *uh = (void *)(iph + 1);
        if ((void *)(uh + 1) > data_end)
            return XDP_PASS;
        key.src_port = uh->source;
        key.dst_port = uh->dest;
        src_port_ptr = &uh->source;
        dst_port_ptr = &uh->dest;
    } else {
        return XDP_PASS;
    }

    struct backend *be = bpf_map_lookup_elem(&conntrack, &key);
    if (!be) {
        __u32 zero = 0;
        __u32 *count = bpf_map_lookup_elem(&backend_count, &zero);
        if (!count || *count == 0)
            return XDP_PASS;

        __u32 index = bpf_get_prandom_u32() % (*count);
        be = bpf_map_lookup_elem(&backends, &index);
        if (!be)
            return XDP_PASS;

        bpf_map_update_elem(&conntrack, &key, be, BPF_ANY);
    }

    // Basic DNAT
    iph->daddr = be->ip;
    if (iph->protocol == IPPROTO_TCP || iph->protocol == IPPROTO_UDP) {
        *dst_port_ptr = be->port;
    }
    iph->check = ip_csum(iph);

    // In a real scenario, we'd also need to update MAC addresses and handle routing.
    // For this experimental version, we'll redirect back to the interface.
    return XDP_TX;
}

char _license[] SEC("license") = "GPL";
