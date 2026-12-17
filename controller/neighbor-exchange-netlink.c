/* Copyright (c) 2025, Red Hat, Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at:
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include <config.h>
#include <errno.h>
#include <stdbool.h>
#include <netinet/in.h>
#include <linux/if_bridge.h>
#include <linux/if_ether.h>
#include <linux/if_link.h>
#include <linux/rtnetlink.h>

#include "hmapx.h"
#include "lib/netlink.h"
#include "lib/netlink-socket.h"
#include "lib/packets.h"
#include "openvswitch/vlog.h"
#include "netlink-utils.h"

#include "neighbor-exchange-netlink.h"
#include "neighbor.h"

/* NDA_NH_ID was added in Linux 5.8 and might be missing in older kernel
 * headers. */
#ifndef HAVE_NDA_NH_ID
#define NDA_NH_ID 13
#endif

/* VNI filtering was added in Linux 5.18.  Keep the wire format available
 * when building against older UAPI headers. */
#ifndef VXLAN_VNIFILTER_MAX
#define IFLA_VXLAN_VNIFILTER 30
#define VXLAN_VNIFILTER_ENTRY 1
#define VXLAN_VNIFILTER_ENTRY_START 1
#endif
#ifndef RTM_NEWTUNNEL
#define RTM_NEWTUNNEL 120
#define RTM_DELTUNNEL 121
struct tunnel_msg {
    uint8_t family;
    uint8_t reserved1;
    uint16_t reserved2;
    uint32_t ifindex;
};
#endif

VLOG_DEFINE_THIS_MODULE(neighbor_exchange_netlink);

/* NTF_EXT_LEARNED was introduced in Linux v3.19, define it if
 * not available. */
#ifndef NTF_EXT_LEARNED
#define NTF_EXT_LEARNED (1 << 4)
#endif

static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(5, 20);

/* Inspired from route_table_dump_one_table() in OVS. */
typedef void ne_table_handle_msg_callback(const struct ne_table_msg *,
                                          void *aux);
static void ne_table_dump_one_ifindex(unsigned char address_family,
                                      int32_t if_index,
                                      ne_table_handle_msg_callback *,
                                      void *aux);
struct ne_msg_handle_data {
    /* Stores 'struct advertise_neighbor_entry'. */
    struct hmapx *neighbors_to_advertise;

    /* Stores 'struct ne_nl_received_neigh'. */
    struct vector *learned_neighbors;

    /* Stores 'struct ne_nl_received_neigh'. */
    struct vector *stale_neighbors;

    /* Stores 'struct advertise_neighbor_entry'. */
    const struct hmap *neighbors;

    /* Interface type. */
    enum neighbor_interface_type type;
};

static void handle_ne_msg(const struct ne_table_msg *, void *data);

static int ne_table_parse__(struct ofpbuf *, size_t ofs,
                            const struct nlmsghdr *,
                            const struct ndmsg *,
                            struct ne_table_msg *);
static int ne_nl_add_neigh(int32_t if_index, uint8_t family,
                           uint16_t state, uint8_t flags,
                           const struct eth_addr *,
                           const struct in6_addr *,
                           uint16_t port, uint16_t vlan);
static int ne_nl_del_neigh(int32_t if_index, uint8_t family,
                           const struct eth_addr *,
                           const struct in6_addr *,
                           uint16_t port, uint16_t vlan);

/* Inserts all neigh entries listed in 'neighbors' (of type
 * 'struct advertise_neighbor_entry') in the table associated to
 * 'if_index'.  Populates 'learned_neighbors' with all neigh entries
 * (struct ne_nl_received_neigh) that exist in the table associated to
 * 'if_index'.
 *
 * Returns 0 on success, errno on failure. */
int
ne_nl_sync_neigh(uint8_t family, int32_t if_index,
                 enum neighbor_interface_type type,
                 const struct hmap *neighbors,
                 struct vector *learned_neighbors)
{
    struct hmapx neighbors_to_advertise =
        HMAPX_INITIALIZER(&neighbors_to_advertise);
    struct vector stale_neighbors =
        VECTOR_EMPTY_INITIALIZER(struct ne_nl_received_neigh);
    struct advertise_neighbor_entry *an;
    int ret = 0;

    HMAP_FOR_EACH (an, node, neighbors) {
        hmapx_add(&neighbors_to_advertise, an);
    }

    struct ne_msg_handle_data data = {
        .neighbors_to_advertise = &neighbors_to_advertise,
        .learned_neighbors = learned_neighbors,
        .stale_neighbors = &stale_neighbors,
        .neighbors = neighbors,
        .type = type,
    };
    ne_table_dump_one_ifindex(family, if_index, handle_ne_msg, &data);

    /* Add any remaining neighbors in the neighbors_to_advertise hmapx to the
     * system table. */
    struct hmapx_node *hn;
    HMAPX_FOR_EACH (hn, &neighbors_to_advertise) {
        an = hn->data;
        int err = ne_nl_add_neigh(if_index, family,
                                  NUD_NOARP,        /* state = static */
                                  0,                /* flags */
                                  &an->lladdr, &an->addr,
                                  0,                /* port */
                                  0);               /* vlan */
        if (err) {
            char addr_s[INET6_ADDRSTRLEN + 1];
            VLOG_WARN_RL(&rl, "Add neigh ifindex=%"PRId32
                              " eth=" ETH_ADDR_FMT " dst=%s"
                              " failed: %s",
                         if_index, ETH_ADDR_ARGS(an->lladdr),
                         ipv6_string_mapped(
                             addr_s, &an->addr) ? addr_s : "(invalid)",
                         ovs_strerror(err));
            if (!ret) {
                /* Report the first error value to the caller. */
                ret = err;
            }
        }
    }

    /* Remove any stale neighbors from the system table. */
    struct ne_nl_received_neigh *ne;
    VECTOR_FOR_EACH_PTR (&stale_neighbors, ne) {
        int err = ne_nl_del_neigh(ne->if_index, ne->family,
                                  &ne->lladdr, &ne->addr,
                                  ne->port, ne->vlan);
        if (err) {
            char addr_s[INET6_ADDRSTRLEN + 1];
            VLOG_WARN_RL(&rl, "Delete neigh ifindex=%"PRId32" vlan=%"PRIu16
                              " eth=" ETH_ADDR_FMT " dst=%s port=%"PRIu16
                              " failed: %s",
                         ne->if_index, ne->vlan, ETH_ADDR_ARGS(ne->lladdr),
                         ipv6_string_mapped(addr_s, &ne->addr)
                         ? addr_s : "(invalid)",
                         ne->port,
                         ovs_strerror(err));
            if (!ret) {
                /* Report the first error value to the caller. */
                ret = err;
            }
        }
    }

    hmapx_destroy(&neighbors_to_advertise);
    vector_destroy(&stale_neighbors);
    return ret;
}

/* OVN expects all static entries added on this ifindex to be OVN-owned.
 * Everything else must be learnt. */
bool
ne_is_ovn_owned(const struct ne_nl_received_neigh *nd,
                enum neighbor_interface_type type)
{
    return !(nd->state & NUD_PERMANENT) && (nd->state & NUD_NOARP)
           && (type == NEIGH_IFACE_LOOPBACK || !(nd->flags & NTF_EXT_LEARNED));
}

/* OVN expects that the VTEP entry either:
 * - doesn't have any MAC address (zeroed out) and the entry is marked
 *   as "permanent"
 * OR
 * - has an IP address (that of the remote VTEP) and is marked as
 *   "extern learned".
 */
bool
ne_is_valid_remote_vtep(struct ne_nl_received_neigh *ne)
{
    if (eth_addr_is_zero(ne->lladdr) && (ne->state & NUD_NOARP) &&
            (ne->state & NUD_PERMANENT)) {
        return true;
    }

    if (ipv6_addr_is_set(&ne->addr) && ne->flags & NTF_EXT_LEARNED) {
        return true;
    }

    return false;
}

/* OVN expects that the FDB entry has a MAC address, the entry is marked as
 * "extern learned", and either has an IP address (that of the remote VTEP)
 * or a nexthop group ID (for ECMP/multi-homed entries). */
bool
ne_is_valid_static_fdb(struct ne_nl_received_neigh *ne)
{
    return !eth_addr_is_zero(ne->lladdr) &&
           (ipv6_addr_is_set(&ne->addr) || ne->nh_id) &&
           ne->flags & NTF_EXT_LEARNED;
}

/* OVN expects that the ARP entry has an IP address, a MAC address,
 * the entry is marked as "extern learned" and "static" (noarp). */
bool
ne_is_valid_static_arp(struct ne_nl_received_neigh *ne)
{
    return !eth_addr_is_zero(ne->lladdr) && ipv6_addr_is_set(&ne->addr) &&
           ne->state & NUD_NOARP && ne->flags & NTF_EXT_LEARNED;
}

static void
ne_table_dump_one_ifindex(unsigned char address_family, int32_t if_index,
                          ne_table_handle_msg_callback *handle_msg_cb,
                          void *aux)
{
    uint64_t reply_stub[NL_DUMP_BUFSIZE / 8];
    struct ofpbuf request, reply, buf;
    struct ndmsg *rq_msg;
    struct nl_dump dump;

    uint8_t request_stub[NETNL_REQ_BUFFER_SIZE];
    ofpbuf_use_stub(&request, request_stub, sizeof request_stub);

    nl_msg_put_nlmsghdr(&request, sizeof *rq_msg, RTM_GETNEIGH, NLM_F_REQUEST);
    rq_msg = ofpbuf_put_zeros(&request, sizeof *rq_msg);
    rq_msg->ndm_family = address_family;
    if (if_index) {
        nl_msg_put_u32(&request, NDA_IFINDEX, if_index);
    }

    nl_dump_start(&dump, NETLINK_ROUTE, &request);
    ofpbuf_uninit(&request);

    ofpbuf_use_stub(&buf, reply_stub, sizeof reply_stub);
    while (nl_dump_next(&dump, &reply, &buf)) {
        struct ne_table_msg msg;

        if (ne_table_parse(&reply, &msg)) {
            struct nlmsghdr *nlmsghdr = nl_msg_nlmsghdr(&reply);

            /* Older kernels do not support filtering.  If so, we
             * filter ourselves. */
            if (!(nlmsghdr->nlmsg_flags & NLM_F_DUMP_FILTERED)) {
                if (msg.nd.family != address_family
                    || (if_index && msg.nd.if_index != if_index)) {
                    continue;
                }
            }
            handle_msg_cb(&msg, aux);
        }
    }
    ofpbuf_uninit(&buf);
    nl_dump_done(&dump);
}

static int
ne_table_parse__(struct ofpbuf *buf, size_t ofs, const struct nlmsghdr *nlmsg,
                 const struct ndmsg *nd, struct ne_table_msg *change)
{
    bool parsed;

    static const struct nl_policy policy[] = {
        [NDA_DST] = { .type = NL_A_U32, .optional = true },
        [NDA_LLADDR] = { .type = NL_A_LL_ADDR, .optional = true },
        [NDA_PORT] = { .type = NL_A_U16, .optional = true },
        [NDA_NH_ID] = { .type = NL_A_U32, .optional = true },
    };

    static const struct nl_policy policy6[] = {
        [NDA_DST] = { .type = NL_A_IPV6, .optional = true },
        [NDA_LLADDR] = { .type = NL_A_LL_ADDR, .optional = true },
        [NDA_PORT] = { .type = NL_A_U16, .optional = true },
        [NDA_NH_ID] = { .type = NL_A_U32, .optional = true },
    };

    static const struct nl_policy policy_bridge[] = {
        [NDA_DST] = { .type = NL_A_UNSPEC, .optional = true,
                      .min_len = sizeof(struct in_addr),
                      .max_len = sizeof(struct in6_addr)},
        [NDA_LLADDR] = { .type = NL_A_LL_ADDR, .optional = true },
        [NDA_PORT] = { .type = NL_A_U16, .optional = true },
        [NDA_SRC_VNI] = { .type = NL_A_U32, .optional = true },
        [NDA_VLAN] = { .type = NL_A_U16, .optional = true },
        [NDA_NH_ID] = { .type = NL_A_U32, .optional = true },
    };

    BUILD_ASSERT(ARRAY_SIZE(policy) == ARRAY_SIZE(policy6));
    BUILD_ASSERT(ARRAY_SIZE(policy) == ARRAY_SIZE(policy_bridge));
    struct nlattr *attrs[ARRAY_SIZE(policy)];

    if (nd->ndm_family == AF_INET) {
        parsed = nl_policy_parse(buf, ofs, policy, attrs,
                                 ARRAY_SIZE(policy));
    } else if (nd->ndm_family == AF_INET6) {
        parsed = nl_policy_parse(buf, ofs, policy6, attrs,
                                 ARRAY_SIZE(policy6));
    } else if (nd->ndm_family == AF_BRIDGE) {
        parsed = nl_policy_parse(buf, ofs, policy_bridge, attrs,
                                 ARRAY_SIZE(policy_bridge));
    } else {
        VLOG_WARN_RL(&rl, "received non AF_INET/AF_INET6/AF_BRIDGE rtnetlink "
                          "neigh message");
        return 0;
    }

    if (parsed) {
        *change = (struct ne_table_msg) {
            .nlmsg_type = nlmsg->nlmsg_type,
            .nd.if_index = nd->ndm_ifindex,
            .nd.family = nd->ndm_family,
            .nd.state = nd->ndm_state,
            .nd.flags = nd->ndm_flags,
            .nd.type = nd->ndm_type,
        };

        if (attrs[NDA_DST]) {
            size_t nda_dst_size = nl_attr_get_size(attrs[NDA_DST]);

            switch (nda_dst_size) {
            case sizeof(uint32_t):
                in6_addr_set_mapped_ipv4(&change->nd.addr,
                                         nl_attr_get_be32(attrs[NDA_DST]));
                break;
            case sizeof(struct in6_addr):
                change->nd.addr = nl_attr_get_in6_addr(attrs[NDA_DST]);
                break;
            default:
                VLOG_DBG_RL(&rl,
                            "neigh message contains non-IPv4/IPv6 NDA_DST");
                return 0;
            }
        }

        if (attrs[NDA_LLADDR]) {
            if (nl_attr_get_size(attrs[NDA_LLADDR]) != ETH_ALEN) {
                VLOG_DBG_RL(&rl, "neigh message contains non-ETH NDA_LLADDR");
                return 0;
            }
            change->nd.lladdr = nl_attr_get_eth_addr(attrs[NDA_LLADDR]);
        }

        if (attrs[NDA_PORT]) {
            change->nd.port = ntohs(nl_attr_get_be16(attrs[NDA_PORT]));
        }

        if (attrs[NDA_SRC_VNI]) {
            change->nd.src_vni = nl_attr_get_u32(attrs[NDA_SRC_VNI]);
        }
        if (attrs[NDA_VLAN]) {
            change->nd.vlan = nl_attr_get_u16(attrs[NDA_VLAN]);
        }

        if (attrs[NDA_NH_ID]) {
            change->nd.nh_id = nl_attr_get_u32(attrs[NDA_NH_ID]);
        }
    } else {
        VLOG_DBG_RL(&rl, "received unparseable rtnetlink neigh message");
        return 0;
    }

    /* Success. */
    return RTNLGRP_NEIGH;
}

static void
handle_ne_msg(const struct ne_table_msg *msg, void *data)
{
    struct ne_msg_handle_data *handle_data = data;
    const struct ne_nl_received_neigh *nd = &msg->nd;

    /* OVN only manages VLAN 0 entries. */
    if (nd->vlan) {
        return;
    }

    if (!ne_is_ovn_owned(nd, handle_data->type)) {
        if (!handle_data->learned_neighbors) {
            return;
        }

        /* Learn the non-OVN entry. */
        vector_push(handle_data->learned_neighbors, nd);
        return;
    }

    /* This neighbor was presumably added by OVN, see if it's still valid.
     * OVN only adds neighbors with port set to 0, all others can be
     * removed. */
    if (!nd->port && handle_data->neighbors_to_advertise) {
        struct advertise_neighbor_entry *an =
            advertise_neigh_find(handle_data->neighbors, nd->lladdr,
                                 &nd->addr);
        if (an) {
            hmapx_find_and_delete(handle_data->neighbors_to_advertise, an);
            return;
        }
    }

    /* Store the entry for deletion. */
    if (handle_data->stale_neighbors) {
        vector_push(handle_data->stale_neighbors, nd);
    }
}

static int
ne_nl_add_neigh(int32_t if_index, uint8_t family,
                uint16_t state, uint8_t flags,
                const struct eth_addr *lladdr,
                const struct in6_addr *addr,
                uint16_t port, uint16_t vlan)
{
    uint32_t nl_flags = NLM_F_REQUEST | NLM_F_ACK |
                        NLM_F_CREATE | NLM_F_REPLACE;
    bool dst_set = !ipv6_is_zero(addr);
    struct ofpbuf request;
    uint8_t request_stub[NETNL_REQ_BUFFER_SIZE];
    ofpbuf_use_stub(&request, request_stub, sizeof request_stub);

    nl_msg_put_nlmsghdr(&request, 0, RTM_NEWNEIGH, nl_flags);

    struct ndmsg *nd = ofpbuf_put_zeros(&request, sizeof *nd);
    *nd = (struct ndmsg) {
        .ndm_family = family,
        .ndm_ifindex = if_index,
        .ndm_state = state,
        .ndm_flags = flags,
    };

    nl_msg_put_unspec(&request, NDA_LLADDR, lladdr, sizeof *lladdr);
    if (dst_set) {
        if (IN6_IS_ADDR_V4MAPPED(addr)) {
            nl_msg_put_be32(&request, NDA_DST, in6_addr_get_mapped_ipv4(addr));
        } else {
            nl_msg_put_in6_addr(&request, NDA_DST, addr);
        }
    }
    if (port) {
        nl_msg_put_u16(&request, NDA_PORT, port);
    }
    if (vlan) {
        nl_msg_put_u16(&request, NDA_VLAN, vlan);
    }

    if (VLOG_IS_DBG_ENABLED()) {
        struct ds msg = DS_EMPTY_INITIALIZER;

        ds_put_format(&msg, "Adding neighbor ifindex %"PRId32 " for eth "
                            ETH_ADDR_FMT " port %"PRIu16" vlan %"PRIu16,
                            if_index, ETH_ADDR_ARGS(*lladdr),
                            port, vlan);
        if (dst_set) {
            ipv6_format_mapped(addr, &msg);
        }
        VLOG_DBG("%s", ds_cstr(&msg));
        ds_destroy(&msg);
    }

    int err = nl_transact(NETLINK_ROUTE, &request, NULL);

    ofpbuf_uninit(&request);
    return err;
}

static int
ne_nl_del_neigh(int32_t if_index, uint8_t family,
                const struct eth_addr *lladdr,
                const struct in6_addr *addr,
                uint16_t port, uint16_t vlan)
{
    uint32_t flags = NLM_F_REQUEST | NLM_F_ACK;
    bool dst_set = !ipv6_is_zero(addr);
    struct ofpbuf request;
    uint8_t request_stub[NETNL_REQ_BUFFER_SIZE];
    ofpbuf_use_stub(&request, request_stub, sizeof request_stub);

    nl_msg_put_nlmsghdr(&request, 0, RTM_DELNEIGH, flags);

    struct ndmsg *nd = ofpbuf_put_zeros(&request, sizeof *nd);
    *nd = (struct ndmsg) {
        .ndm_family = family,
        .ndm_ifindex = if_index,
    };

    nl_msg_put_unspec(&request, NDA_LLADDR, lladdr, sizeof *lladdr);
    if (dst_set) {
        if (IN6_IS_ADDR_V4MAPPED(addr)) {
            nl_msg_put_be32(&request, NDA_DST, in6_addr_get_mapped_ipv4(addr));
        } else {
            nl_msg_put_in6_addr(&request, NDA_DST, addr);
        }
    }
    if (port) {
        nl_msg_put_u16(&request, NDA_PORT, port);
    }
    if (vlan) {
        nl_msg_put_u16(&request, NDA_VLAN, vlan);
    }

    if (VLOG_IS_DBG_ENABLED()) {
        struct ds msg = DS_EMPTY_INITIALIZER;

        ds_put_format(&msg, "Removing neighbor ifindex %"PRId32 " for eth "
                            ETH_ADDR_FMT " port %"PRIu16" vlan %"PRIu16,
                            if_index, ETH_ADDR_ARGS(*lladdr),
                            port, vlan);
        if (dst_set) {
            ds_put_char(&msg, ' ');
            ipv6_format_mapped(addr, &msg);
        }
        VLOG_DBG("%s", ds_cstr(&msg));
        ds_destroy(&msg);
    }

    int err = nl_transact(NETLINK_ROUTE, &request, NULL);

    ofpbuf_uninit(&request);
    return err;
}

/* Parse Netlink message in buf, which is expected to contain a UAPI ndmsg
 * header and associated neighbor attributes.
 *
 * Return RTNLGRP_NEIGH on success, and 0 on a parse error. */
int
ne_table_parse(struct ofpbuf *buf, void *change)
{
    struct nlmsghdr *nlmsg = ofpbuf_at(buf, 0, NLMSG_HDRLEN);
    struct ndmsg *nd = ofpbuf_at(buf, NLMSG_HDRLEN, sizeof *nd);

    if (!nlmsg || !nd) {
        return 0;
    }

    return ne_table_parse__(buf, NLMSG_HDRLEN + sizeof *nd,
                            nlmsg, nd, change);
}

int32_t
ne_nl_ifindex_get(const char *ifname)
{
    return nl_ifindex_get(ifname);
}

int
ne_nl_create_bridge(const char *ifname)
{
    return nl_create_device(ifname, "bridge");
}

int
ne_nl_create_lo(const char *ifname)
{
    return nl_create_device(ifname, "dummy");
}

struct ne_nl_link_offsets {
    size_t linkinfo;
    size_t data;
};

/* Start a new, administratively up link.  The caller supplies the
 * kind-specific attributes inside IFLA_INFO_DATA. */
static struct ne_nl_link_offsets
ne_nl_start_link(struct ofpbuf *request, const char *name, const char *kind,
                 int32_t parent)
{
    ofpbuf_init(request, 0);
    nl_msg_put_nlmsghdr(request, 0, RTM_NEWLINK,
                        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL);
    struct ifinfomsg *ifi = ofpbuf_put_zeros(request, sizeof *ifi);
    ifi->ifi_change = ifi->ifi_flags = IFF_UP;
    nl_msg_put_string(request, IFLA_IFNAME, name);
    if (parent > 0) {
        nl_msg_put_u32(request, IFLA_LINK, parent);
    }

    struct ne_nl_link_offsets offsets;
    offsets.linkinfo = nl_msg_start_nested(request, IFLA_LINKINFO);
    nl_msg_put_string(request, IFLA_INFO_KIND, kind);
    offsets.data = nl_msg_start_nested(request, IFLA_INFO_DATA);
    return offsets;
}

static int
ne_nl_finish_link(struct ofpbuf *request, struct ne_nl_link_offsets offsets)
{
    nl_msg_end_nested(request, offsets.data);
    nl_msg_end_nested(request, offsets.linkinfo);
    int err = nl_transact(NETLINK_ROUTE, request, NULL);
    ofpbuf_uninit(request);
    return err;
}

int
ne_nl_create_svd_bridge(const char *ifname)
{
    struct ofpbuf request;
    struct ne_nl_link_offsets offsets =
        ne_nl_start_link(&request, ifname, "bridge", 0);
    nl_msg_put_u8(&request, IFLA_BR_VLAN_FILTERING, 1);
    nl_msg_put_u16(&request, IFLA_BR_VLAN_DEFAULT_PVID, 0);
    return ne_nl_finish_link(&request, offsets);
}

int
ne_nl_create_vlan(const char *ifname, const char *parent, uint16_t vid)
{
    if (!vid || vid >= VLAN_VID_MASK) {
        return EINVAL;
    }
    int32_t index = nl_ifindex_get(parent);
    if (!index) {
        return ENODEV;
    }
    struct ofpbuf request;
    struct ne_nl_link_offsets offsets =
        ne_nl_start_link(&request, ifname, "vlan", index);
    nl_msg_put_u16(&request, IFLA_VLAN_ID, vid);
    return ne_nl_finish_link(&request, offsets);
}

static int
ne_nl_create_vxlan__(const char *ifname, const uint32_t *vni,
                     const struct in6_addr *local_ip, uint16_t dst_port,
                     int32_t link_ifindex, bool vnifilter)
{
    struct ofpbuf request;
    struct ne_nl_link_offsets offsets =
        ne_nl_start_link(&request, ifname, "vxlan", 0);
    if (vni) {
        nl_msg_put_u32(&request, IFLA_VXLAN_ID, *vni);
    } else {
        nl_msg_put_u8(&request, IFLA_VXLAN_COLLECT_METADATA, 1);
        if (vnifilter) {
            nl_msg_put_u8(&request, IFLA_VXLAN_VNIFILTER, 1);
        }
    }
    if (link_ifindex > 0) {
        nl_msg_put_u32(&request, IFLA_VXLAN_LINK, link_ifindex);
    }
    nl_msg_put_u8(&request, IFLA_VXLAN_LEARNING, 0);
    nl_msg_put_be16(&request, IFLA_VXLAN_PORT, htons(dst_port));

    if (IN6_IS_ADDR_V4MAPPED(local_ip)) {
        ovs_be32 ipv4 = in6_addr_get_mapped_ipv4(local_ip);
        nl_msg_put_be32(&request, IFLA_VXLAN_LOCAL, ipv4);
    } else {
        nl_msg_put_in6_addr(&request, IFLA_VXLAN_LOCAL6, local_ip);
    }

    return ne_nl_finish_link(&request, offsets);
}

int
ne_nl_create_vxlan(const char *ifname, uint32_t vni,
                   const struct in6_addr *local_ip, uint16_t dst_port,
                   int32_t link_ifindex)
{
    return ne_nl_create_vxlan__(ifname, &vni, local_ip, dst_port,
                                link_ifindex, false);
}

/* Older kernels may silently ignore IFLA_VXLAN_VNIFILTER.  Check the
 * actual device, including when reusing one after a controller restart. */
int
ne_nl_get_vnifilter(const char *ifname, bool *enabled)
{
    struct ofpbuf request, *reply;
    ofpbuf_init(&request, 0);
    nl_msg_put_nlmsghdr(&request, 0, RTM_GETLINK, NLM_F_REQUEST);
    ofpbuf_put_zeros(&request, sizeof(struct ifinfomsg));
    nl_msg_put_string(&request, IFLA_IFNAME, ifname);
    int err = nl_transact(NETLINK_ROUTE, &request, &reply);
    ofpbuf_uninit(&request);
    if (err) {
        return err;
    }

    size_t offset = NLMSG_LENGTH(sizeof(struct ifinfomsg));
    const struct nlattr *info = reply->size >= offset
        ? nl_attr_find(reply, offset, IFLA_LINKINFO) : NULL;
    const struct nlattr *kind = info
        ? nl_attr_find_nested(info, IFLA_INFO_KIND) : NULL;
    const struct nlattr *data = info
        ? nl_attr_find_nested(info, IFLA_INFO_DATA) : NULL;
    if (!kind || nl_attr_get_size(kind) != sizeof "vxlan"
        || memcmp(nl_attr_get(kind), "vxlan", sizeof "vxlan") || !data) {
        err = EINVAL;
    } else {
        const struct nlattr *external =
            nl_attr_find_nested(data, IFLA_VXLAN_COLLECT_METADATA);
        const struct nlattr *filter =
            nl_attr_find_nested(data, IFLA_VXLAN_VNIFILTER);
        if (!external || nl_attr_get_size(external) != 1
            || !nl_attr_get_u8(external)) {
            err = EINVAL;
        } else if (filter && nl_attr_get_size(filter) != 1) {
            err = EPROTO;
        } else {
            *enabled = filter && nl_attr_get_u8(filter);
        }
    }
    ofpbuf_delete(reply);
    return err;
}

int
ne_nl_create_svd_vxlan(const char *ifname, const struct in6_addr *local_ip,
                       uint16_t dst_port, int32_t link_ifindex,
                       bool *vnifilter_enabled)
{
    int err = ne_nl_create_vxlan__(ifname, NULL, local_ip, dst_port,
                                   link_ifindex, true);
    if (err == EOPNOTSUPP) {
        err = ne_nl_create_vxlan__(ifname, NULL, local_ip, dst_port,
                                   link_ifindex, false);
    }
    if (err) {
        return err;
    }
    return ne_nl_get_vnifilter(ifname, vnifilter_enabled);
}

int
ne_nl_set_master(const char *slave, const char *master)
{
    int err = 0;
    int32_t master_idx = nl_ifindex_get(master);
    if (!master_idx) {
        return ENODEV;
    }

    struct ofpbuf request;
    ofpbuf_init(&request, 0);

    nl_msg_put_nlmsghdr(&request, 0, RTM_NEWLINK,
                        NLM_F_REQUEST | NLM_F_ACK);
    ofpbuf_put_zeros(&request, sizeof(struct ifinfomsg));
    nl_msg_put_string(&request, IFLA_IFNAME, slave);
    nl_msg_put_u32(&request, IFLA_MASTER, master_idx);

    err = nl_transact(NETLINK_ROUTE, &request, NULL);
    ofpbuf_uninit(&request);
    return err;
}

int
ne_nl_set_iface_mac_addr(const char *ifname, const struct eth_addr *mac)
{
    int err = 0;
    struct ofpbuf request;
    ofpbuf_init(&request, 0);

    nl_msg_put_nlmsghdr(&request, 0, RTM_NEWLINK,
                        NLM_F_REQUEST | NLM_F_ACK);
    ofpbuf_put_zeros(&request, sizeof(struct ifinfomsg));
    nl_msg_put_string(&request, IFLA_IFNAME, ifname);
    nl_msg_put_unspec(&request, IFLA_ADDRESS, mac, sizeof *mac);

    err = nl_transact(NETLINK_ROUTE, &request, NULL);
    ofpbuf_uninit(&request);
    return err;
}

int
ne_nl_delete_iface(const char *ifname)
{
    return nl_delete_device(ifname);
}

int
ne_nl_create_vrf(const char *ifname, uint32_t table_id)
{
    if (TABLE_ID_VALID(table_id) && table_id != RT_TABLE_DEFAULT
        && table_id != RT_TABLE_MAIN) {
        return nl_create_vrf(ifname, table_id);
    }

    VLOG_WARN_RL(&rl, "attempt to create VRF using invalid table id %"PRIu32,
                 table_id);

    return EINVAL;
}

/* RTM_DELLINK with AF_BRIDGE removes bridge attributes, not the link.
 * Always address the device by index for these requests. */
static int
ne_nl_start_bridge_request(struct ofpbuf *request, const char *ifname,
                           bool add)
{
    int32_t index = nl_ifindex_get(ifname);
    if (!index) {
        return ENODEV;
    }
    ofpbuf_init(request, 0);
    nl_msg_put_nlmsghdr(request, 0, add ? RTM_SETLINK : RTM_DELLINK,
                        NLM_F_REQUEST | NLM_F_ACK);
    struct ifinfomsg *ifi = ofpbuf_put_zeros(request, sizeof *ifi);
    ifi->ifi_family = AF_BRIDGE;
    ifi->ifi_index = index;
    return 0;
}

/* Apply after enslaving the external VXLAN device to the bridge. */
int
ne_nl_set_bridge_port_options(const char *ifname)
{
    struct ofpbuf request;
    int err = ne_nl_start_bridge_request(&request, ifname, true);
    if (err) {
        return err;
    }

    size_t port = nl_msg_start_nested_with_flag(&request, IFLA_PROTINFO);
    nl_msg_put_u8(&request, IFLA_BRPORT_VLAN_TUNNEL, 1);
    nl_msg_put_u8(&request, IFLA_BRPORT_NEIGH_SUPPRESS, 1);
    nl_msg_put_u8(&request, IFLA_BRPORT_LEARNING, 0);
    nl_msg_end_nested(&request, port);
    err = nl_transact(NETLINK_ROUTE, &request, NULL);
    ofpbuf_uninit(&request);
    return err;
}

int
ne_nl_update_vlan(const char *ifname, uint16_t vid,
                  enum ne_nl_vlan_membership membership, bool add)
{
    if (!vid || vid >= VLAN_VID_MASK) {
        return EINVAL;
    }
    struct bridge_vlan_info vlan = { .vid = vid };
    if (membership == NE_VLAN_DUMMY_PORT && add) {
        vlan.flags = BRIDGE_VLAN_INFO_PVID | BRIDGE_VLAN_INFO_UNTAGGED;
    }

    struct ofpbuf request;
    int err = ne_nl_start_bridge_request(&request, ifname, add);
    if (err) {
        return err;
    }
    size_t af = nl_msg_start_nested(&request, IFLA_AF_SPEC);
    if (membership == NE_VLAN_BRIDGE_SELF) {
        nl_msg_put_u16(&request, IFLA_BRIDGE_FLAGS, BRIDGE_FLAGS_SELF);
    }
    nl_msg_put_unspec(&request, IFLA_BRIDGE_VLAN_INFO, &vlan, sizeof vlan);
    nl_msg_end_nested(&request, af);
    err = nl_transact(NETLINK_ROUTE, &request, NULL);
    ofpbuf_uninit(&request);
    return err;
}

int
ne_nl_update_vlan_tunnel(const char *ifname, uint16_t vid, uint32_t vni,
                         bool add)
{
    if (!vid || vid >= VLAN_VID_MASK || !vni || vni > 0xffffff) {
        return EINVAL;
    }
    struct ofpbuf request;
    int err = ne_nl_start_bridge_request(&request, ifname, add);
    if (err) {
        return err;
    }
    size_t af = nl_msg_start_nested(&request, IFLA_AF_SPEC);
    size_t tunnel = nl_msg_start_nested(&request,
                                        IFLA_BRIDGE_VLAN_TUNNEL_INFO);
    nl_msg_put_u16(&request, IFLA_BRIDGE_VLAN_TUNNEL_VID, vid);
    nl_msg_put_u32(&request, IFLA_BRIDGE_VLAN_TUNNEL_ID, vni);
    nl_msg_end_nested(&request, tunnel);
    nl_msg_end_nested(&request, af);
    err = nl_transact(NETLINK_ROUTE, &request, NULL);
    ofpbuf_uninit(&request);
    return err;
}

/* Only needed if the external device has VNI filtering enabled. */
int
ne_nl_update_vni(const char *ifname, uint32_t vni, bool add)
{
    if (!vni || vni > 0xffffff) {
        return EINVAL;
    }
    int32_t index = nl_ifindex_get(ifname);
    if (!index) {
        return ENODEV;
    }
    struct ofpbuf request;
    ofpbuf_init(&request, 0);
    nl_msg_put_nlmsghdr(&request, 0, add ? RTM_NEWTUNNEL : RTM_DELTUNNEL,
                        NLM_F_REQUEST | NLM_F_ACK);
    struct tunnel_msg *msg = ofpbuf_put_zeros(&request, sizeof *msg);
    msg->family = AF_BRIDGE;
    msg->ifindex = index;
    size_t entry = nl_msg_start_nested_with_flag(&request,
                                                 VXLAN_VNIFILTER_ENTRY);
    nl_msg_put_u32(&request, VXLAN_VNIFILTER_ENTRY_START, vni);
    nl_msg_end_nested(&request, entry);
    int err = nl_transact(NETLINK_ROUTE, &request, NULL);
    ofpbuf_uninit(&request);
    return err;
}
