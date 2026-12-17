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

#ifndef NEIGHBOR_EXCHANGE_NETLINK_H
#define NEIGHBOR_EXCHANGE_NETLINK_H 1

#include <netinet/in.h>
#include <stdint.h>

#include "openvswitch/hmap.h"
#include "openvswitch/ofpbuf.h"

#include "neighbor.h"
#include "vec.h"

struct ne_nl_received_neigh {
    int32_t if_index;
    uint8_t  family;        /* AF_INET/AF_INET6/AF_BRIDGE. */

    struct eth_addr lladdr; /* Interface index where the neigh is learnt on. */
    struct in6_addr addr;   /* In case of 'dst' entries non-zero;
                             * all zero otherwise. */
    uint32_t src_vni;       /* Local VNI of a shared VXLAN FDB entry. */
    uint16_t vlan;          /* Parsed from NDA_VLAN. */
    uint16_t port;          /* UDP port, e.g., for VXLAN,
                             * parsed from NDA_PORT. */
    uint16_t state;         /* A value out of NUD_*,
                             * from linux/neighbour.h. */
    uint8_t  flags;         /* A combination of NTF_* flags,
                             * from linux/neighbour.h. */
    uint8_t  type;          /* A value out of 'rtm_type' from linux/rtnetlink.h
                             * e.g., RTN_UNICAST, RTN_MULTICAST. */
    uint32_t nh_id;         /* ID of nexthop group if present, 0 otherwise. */
};

/* A digested version of a neigh message sent down by the kernel to indicate
 * that a neigh entry has changed. */
struct ne_table_msg {
    uint16_t nlmsg_type;            /* E.g. RTM_NEWNEIGH, RTM_DELNEIGH. */
    struct ne_nl_received_neigh nd; /* Data parsed from this message. */
};

int32_t ne_nl_ifindex_get(const char *ifname);
int ne_nl_create_vxlan(const char *ifname, uint32_t vni,
                       const struct in6_addr *local_ip, uint16_t dst_port,
                       int32_t link_ifindex);
int ne_nl_create_bridge(const char *ifname);
int ne_nl_create_lo(const char *ifname);
int ne_nl_create_vrf(const char *ifname, uint32_t table_id);
int ne_nl_set_master(const char *slave, const char *master);
int ne_nl_set_iface_mac_addr(const char *ifname, const struct eth_addr *mac);
int ne_nl_delete_iface(const char *ifname);

/* SVD link and bridge operations. */
int ne_nl_create_svd_bridge(const char *ifname);
int ne_nl_create_svd_vxlan(const char *ifname, const struct in6_addr *local_ip,
                           uint16_t dst_port, int32_t link_ifindex,
                           bool *vnifilter_enabled);
int ne_nl_get_vnifilter(const char *ifname, bool *enabled);
int ne_nl_create_vlan(const char *ifname, const char *parent, uint16_t vid);
int ne_nl_set_bridge_port_options(const char *ifname);

enum ne_nl_vlan_membership {
    NE_VLAN_BRIDGE_SELF,
    NE_VLAN_VXLAN_PORT,
    NE_VLAN_DUMMY_PORT,
};

int ne_nl_update_vlan(const char *ifname, uint16_t vid,
                      enum ne_nl_vlan_membership membership, bool add);
int ne_nl_update_vlan_tunnel(const char *ifname, uint16_t vid, uint32_t vni,
                             bool add);
int ne_nl_update_vni(const char *ifname, uint32_t vni, bool add);

int ne_nl_sync_neigh(uint8_t family, int32_t if_index,
                     enum neighbor_interface_type type,
                     const struct hmap *neighbors,
                     struct vector *learned_neighbors);

bool ne_is_ovn_owned(const struct ne_nl_received_neigh *nd,
                     enum neighbor_interface_type type);
bool ne_is_valid_remote_vtep(struct ne_nl_received_neigh *ne);
bool ne_is_valid_static_fdb(struct ne_nl_received_neigh *ne);
bool ne_is_valid_static_arp(struct ne_nl_received_neigh *ne);

int ne_table_parse(struct ofpbuf *, void *change);

#endif /* NEIGHBOR_EXCHANGE_NETLINK_H */
