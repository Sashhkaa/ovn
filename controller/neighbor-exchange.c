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
#include <linux/neighbour.h>
#include <net/if.h>

#include "bitmap.h"
#include "host-if-monitor.h"
#include "lib/sset.h"
#include "neighbor.h"
#include "neighbor-exchange.h"
#include "neighbor-exchange-netlink.h"
#include "route-exchange-netlink.h"
#include "openvswitch/poll-loop.h"
#include "openvswitch/vlog.h"
#include "ovn-util.h"
#include "packets.h"
#include "vec.h"
#include "unixctl.h"

VLOG_DEFINE_THIS_MODULE(neighbor_exchange);

static uint32_t evpn_remote_vtep_hash(const struct in6_addr *ip,
                                      uint16_t port, uint32_t vni);
static void evpn_remote_vtep_add(struct hmap *remote_vteps, struct in6_addr ip,
                                 uint16_t port, uint32_t vni);
static struct evpn_remote_vtep *evpn_remote_vtep_find(
    const struct hmap *remote_vteps, const struct in6_addr *ip,
    uint16_t port, uint32_t vni);
static void evpn_static_entry_add(struct hmap *static_entries,
                                  struct eth_addr mac, struct in6_addr ip,
                                  uint32_t vni, uint32_t nh_id);
static struct evpn_static_entry *evpn_static_entry_find(
    const struct hmap *static_entries, struct eth_addr mac,
    struct in6_addr ip, uint32_t vni, uint32_t nh_id);
static uint32_t evpn_static_entry_hash(const struct eth_addr *mac,
                                       const struct in6_addr *ip,
                                       uint32_t vni, uint32_t nh_id);

static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(5, 20);

/* Last neighbor_exchange netlink operation. */
static int neighbor_exchange_nl_status;

#define CLEAR_NEIGHBOR_EXCHANGE_NL_STATUS() \
    do {                                    \
        neighbor_exchange_nl_status = 0;    \
    } while (0)

#define SET_NEIGHBOR_EXCHANGE_NL_STATUS(error)     \
    do {                                           \
        if (!neighbor_exchange_nl_status) {        \
            neighbor_exchange_nl_status = (error); \
            if (error) {                           \
                poll_immediate_wake();             \
            }                                      \
        }                                          \
    } while (0)

/* Tracks the EVPN interface stack of a single VNI.
 *
 * Presence in 'maintained_evpn_entries' means "OVN may have created kernel
 * devices for this VNI and is therefore responsible for tearing them down".
 * An entry is inserted before the first netlink call is issued, so that a
 * stack that was only partially created is still cleaned up later. */
struct maintained_evpn_entry_mvd {
    struct hmap_node node;
    /* The configuration the devices were last (re)created with, i.e. what
     * the kernel is expected to hold.  It is updated as soon as the
     * previous devices are gone, even if creating the new ones then fails,
     * so that a partial failure doesn't leave a permanent difference
     * against the desired configuration. */
    struct neighbor_ovn_maintain_entry entry;
    /* False if the last attempt to apply 'entry' didn't fully succeed.  The
     * next run then repairs the stack by re-running the idempotent create
     * path instead of tearing it down and rebuilding it. */
    bool synced;
};

static struct hmap maintained_evpn_entries =
    HMAP_INITIALIZER(&maintained_evpn_entries);

static struct maintained_evpn_entry_mvd *
maintained_evpn_entry_find(const struct hmap *entries, uint32_t vni)
{
    struct maintained_evpn_entry_mvd *me;
    HMAP_FOR_EACH_WITH_HASH (me, node, hash_int(vni, 0), entries) {
        if (me->entry.vni == vni) {
            return me;
        }
    }

    return NULL;
}

/* Deletes the interfaces for 'entry'. Returns true if all of them were
 * deleted (or were already absent), false if any netlink call failed. */
static bool
evpn_delete_devices(struct neighbor_ovn_maintain_entry *entry)
{
    int error;
    bool ok = true;

    error = ne_nl_delete_iface(entry->br_if_name);
    if (error && error != ENODEV) {
        VLOG_WARN_RL(&rl, "Unable to delete bridge interface %s: %s",
                     entry->br_if_name, ovs_strerror(error));
        SET_NEIGHBOR_EXCHANGE_NL_STATUS(error);
        ok = false;
    }

    error = ne_nl_delete_iface(entry->vxlan_if_name);
    if (error && error != ENODEV) {
        VLOG_WARN_RL(&rl, "Unable to delete VXLAN interface %s: %s",
                     entry->vxlan_if_name, ovs_strerror(error));
        SET_NEIGHBOR_EXCHANGE_NL_STATUS(error);
        ok = false;
    }

    error = ne_nl_delete_iface(entry->vrf_if_name);
    if (error && error != ENODEV) {
        VLOG_WARN_RL(&rl, "Unable to delete vrf interface %s: %s",
                     entry->vrf_if_name, ovs_strerror(error));
        SET_NEIGHBOR_EXCHANGE_NL_STATUS(error);
        ok = false;
    }

    error = ne_nl_delete_iface(entry->lo_if_name);
    if (error && error != ENODEV) {
        VLOG_WARN_RL(&rl, "Unable to delete dummy interface %s: %s",
                     entry->lo_if_name, ovs_strerror(error));
        SET_NEIGHBOR_EXCHANGE_NL_STATUS(error);
        ok = false;
    }

    /* Refresh the host-if-monitor ifindex cache for the interfaces we
     * monitor for neighbor sync, so a lookup later in this same engine
     * iteration doesn't use a stale ifindex. */
    host_if_monitor_invalidate(entry->br_if_name);
    host_if_monitor_invalidate(entry->vxlan_if_name);
    host_if_monitor_invalidate(entry->lo_if_name);

    return ok;
}

static bool
set_bridge_evpn_device_addr(struct neighbor_ovn_maintain_entry *entry)
{
    int err;
    if (entry->br_config.has_addr) {
        err = ne_nl_set_iface_mac_addr(entry->br_if_name,
                                       &entry->br_config.lladdr);
        if (err) {
            VLOG_WARN_RL(&rl, "Unable set mac address on interface %s: %s",
                         entry->br_if_name, ovs_strerror(err));
            SET_NEIGHBOR_EXCHANGE_NL_STATUS(err);
            return false;
        }
    }

    return true;
}

/* Creates the interfaces for 'entry'. Returns true if the whole stack was
 * created successfully (or already existed), false if any netlink call
 * failed. */
static bool
evpn_create_devices(struct neighbor_ovn_maintain_entry *entry)
{
    char link_dev[IFNAMSIZ];
    snprintf(link_dev, sizeof link_dev, "vxlan_sys_%"PRIu16,
             entry->vxlan_link_port);
    int32_t link_ifindex = ne_nl_ifindex_get(link_dev);
    int err;
    bool ok = true;

    if (link_ifindex <= 0) {
        VLOG_WARN_RL(&rl,
                     "Unable to find EVPN VXLAN link interface %s",
                     link_dev);
        SET_NEIGHBOR_EXCHANGE_NL_STATUS(ENODEV);
        return false;
    }

    if (entry->br_config.has_addr
        && nrm_mode_IP_is_set(entry->redistribute_mode)) {
        err = ne_nl_create_vrf(entry->vrf_if_name, entry->vni);
        if (err && err != EEXIST) {
            VLOG_WARN_RL(&rl,
                         "Unable to create VRF %s for datapath %s",
                         entry->vrf_if_name, ovs_strerror(err));
            SET_NEIGHBOR_EXCHANGE_NL_STATUS(err);
            ok = false;
        }
    }

    err = ne_nl_create_vxlan(entry->vxlan_if_name, entry->vni,
                             &entry->local_ip, entry->fake_vxlan_port,
                             link_ifindex);
    if (err && err != EEXIST) {
        VLOG_WARN_RL(&rl,
                     "Unable to create VXLAN interface %s for "
                     "VNI %"PRIu32": %s",
                     entry->vxlan_if_name, entry->vni, ovs_strerror(err));
        SET_NEIGHBOR_EXCHANGE_NL_STATUS(err);
        ok = false;
    }

    err = ne_nl_create_bridge(entry->br_if_name);
    if (err && err != EEXIST) {
        VLOG_WARN_RL(&rl,
                     "Unable to create bridge interface %s for "
                     "VNI %"PRIu32": %s",
                     entry->br_if_name, entry->vni, ovs_strerror(err));
        SET_NEIGHBOR_EXCHANGE_NL_STATUS(err);
        ok = false;
    }

    if (!set_bridge_evpn_device_addr(entry)) {
        ok = false;
    }

    if (entry->br_config.has_addr
        && nrm_mode_IP_is_set(entry->redistribute_mode)) {
        err = ne_nl_set_master(entry->br_if_name, entry->vrf_if_name);
        if (err) {
            VLOG_WARN_RL(&rl, "Unable to enslave %s to bridge %s: %s",
                         entry->br_if_name, entry->vrf_if_name,
                         ovs_strerror(err));
            SET_NEIGHBOR_EXCHANGE_NL_STATUS(err);
            ok = false;
        }
    }

    if (nrm_mode_FDB_is_set(entry->redistribute_mode)) {
        err = ne_nl_create_lo(entry->lo_if_name);
        if (err && err != EEXIST) {
            VLOG_WARN_RL(&rl,
                         "Unable to create dummy interface %s for "
                         "VNI %"PRIu32": %s",
                         entry->lo_if_name, entry->vni, ovs_strerror(err));
            SET_NEIGHBOR_EXCHANGE_NL_STATUS(err);
            ok = false;
        }
        err = ne_nl_set_master(entry->lo_if_name, entry->br_if_name);
        if (err) {
            VLOG_WARN_RL(&rl, "Unable to enslave %s to bridge %s: %s",
                         entry->lo_if_name, entry->br_if_name,
                         ovs_strerror(err));
            SET_NEIGHBOR_EXCHANGE_NL_STATUS(err);
            ok = false;
        }
    }

    err = ne_nl_set_master(entry->vxlan_if_name, entry->br_if_name);
    if (err) {
        VLOG_WARN_RL(&rl, "Unable to enslave %s to bridge %s: %s",
                     entry->vxlan_if_name, entry->br_if_name,
                     ovs_strerror(err));
        SET_NEIGHBOR_EXCHANGE_NL_STATUS(err);
        ok = false;
    }

    /* Refresh the host-if-monitor ifindex cache so a lookup later in this
     * same engine iteration picks up the newly (re)created interfaces
     * instead of a stale ifindex left over from before they were
     * deleted/recreated. */
    host_if_monitor_invalidate(entry->br_if_name);
    host_if_monitor_invalidate(entry->vxlan_if_name);
    host_if_monitor_invalidate(entry->lo_if_name);

    return ok;
}

/* Returns true if a change between 'old_entry' and 'entry' requires
 * deleting and recreating the whole VRF/bridge/VXLAN/lo interface stack,
 * rather than updating it in place.  This is the case when:
 *
 * - The VXLAN device's local IP, UDP destination port or link changed.
 *
 * - The bridge gained or lost its L3 address ('has_addr'): this changes
 *   whether a VRF is needed at all.
 *
 * - The redistribution mode changed (FDB and/or IP bits): this changes
 *   whether the loopback advertise interface is needed at all.
 *
 * Recreating the whole stack in these cases is simpler and less
 * error-prone than trying to patch each interface individually. */
static bool
should_destroy_interfaces(const struct neighbor_ovn_maintain_entry *entry,
                          const struct neighbor_ovn_maintain_entry *old_entry)
{
    return !ipv6_addr_equals(&old_entry->local_ip, &entry->local_ip) ||
           old_entry->fake_vxlan_port != entry->fake_vxlan_port ||
           old_entry->vxlan_link_port != entry->vxlan_link_port ||
           old_entry->br_config.has_addr != entry->br_config.has_addr ||
           old_entry->redistribute_mode != entry->redistribute_mode ||
           (entry->br_config.has_addr
           && !eth_addr_equals(old_entry->br_config.lladdr,
                               entry->br_config.lladdr));
}

/* Brings the kernel devices of a VNI in line with the desired configuration
 * 'entry', recording in 'me' what was actually applied.  'has_old' tells
 * whether 'me->entry' describes devices we created in a previous run. */
static void
maintain_evpn_devices(const struct neighbor_ovn_maintain_entry *entry,
                      struct maintained_evpn_entry_mvd *me, bool has_old)
{
    if (has_old && should_destroy_interfaces(entry, &me->entry)) {
        if (!evpn_delete_devices(&me->entry)) {
            /* The old devices are (partly) still around, so 'me->entry'
             * keeps describing them and the next run retries the
             * teardown. */
            me->synced = false;
            return;
        }
    } else if (me->synced) {
        /* Nothing changed and the stack was fully applied. */
        return;
    }

    /* Either there were no devices yet, or the old ones are now gone: from
     * here on 'entry' is what the kernel is expected to hold, even if the
     * creation below only partially succeeds.  Otherwise the difference
     * against 'entry' would never go away and we would tear the stack down
     * and rebuild it on every single run. */
    me->entry = *entry;
    me->synced = evpn_create_devices(&me->entry);
}

struct maintained_evpn_entry_svd {
    struct hmap_node node;
    struct neighbor_ovn_maintain_entry entry;
    uint16_t vid;
    bool synced;
    bool stale;
};

struct maintained_svd_data {
    struct hmap entries;
    unsigned long allocated_vids[BITMAP_N_LONGS(VLAN_VID_MASK)];
    struct in6_addr local_ip;
    struct eth_addr rmac;
    uint16_t fake_vxlan_port;
    uint16_t vxlan_link_port;
    bool vnifilter_enabled;
    bool synced;
};

static struct maintained_svd_data svd = {
    .entries = HMAP_INITIALIZER(&svd.entries),
};

static struct maintained_evpn_entry_svd *
svd_find(uint32_t vni)
{
    struct maintained_evpn_entry_svd *me;
    HMAP_FOR_EACH_WITH_HASH (me, node, hash_int(vni, 0), &svd.entries) {
        if (me->entry.vni == vni) {
            return me;
        }
    }
    return NULL;
}

static bool
svd_check(int err, const char *operation, const char *name)
{
    if (err) {
        VLOG_WARN_RL(&rl, "SVD: cannot %s %s: %s", operation, name,
                     ovs_strerror(err));
        SET_NEIGHBOR_EXCHANGE_NL_STATUS(err);
    }
    return !err;
}

static bool
svd_add(int err, const char *name)
{
    return err == EEXIST || svd_check(err, "configure", name);
}

static bool
svd_remove(int err, const char *name)
{
    return err == ENODEV || err == ENOENT || svd_check(err, "remove", name);
}

static bool
svd_delete_link(const char *name)
{
    int err = ne_nl_delete_iface(name);
    host_if_monitor_invalidate(name);
    return svd_remove(err, name);
}

static bool
svd_ensure_infrastructure(const struct neighbor_ovn_maintain_entry *entry)
{
    if (svd.synced) {
        return true;
    }

    char parent[IFNAMSIZ];
    snprintf(parent, sizeof parent, "vxlan_sys_%"PRIu16,
             entry->vxlan_link_port);
    int32_t index = ne_nl_ifindex_get(parent);
    if (!index) {
        return svd_check(ENODEV, "find", parent);
    }

    /* Track even a partially created stack for cleanup. */
    svd.local_ip = entry->local_ip;
    svd.rmac = entry->br_config.lladdr;
    svd.fake_vxlan_port = entry->fake_vxlan_port;
    svd.vxlan_link_port = entry->vxlan_link_port;

    const char *br = EVPN_SVD_BRIDGE;
    const char *vx = EVPN_SVD_VXLAN;
    if (!svd_add(ne_nl_create_svd_bridge(br), br) ||
        !svd_check(ne_nl_set_iface_mac_addr(br, &svd.rmac),
                   "set MAC on", br)) {
        return false;
    }

    int err = ne_nl_create_svd_vxlan(vx, &svd.local_ip, svd.fake_vxlan_port,
                                     index, &svd.vnifilter_enabled);
    host_if_monitor_invalidate(vx);
    host_if_monitor_invalidate(br);
    if (err == EEXIST) {
        err = ne_nl_get_vnifilter(vx, &svd.vnifilter_enabled);
    }
    svd.synced = svd_check(err, "configure", vx)
        && svd_check(ne_nl_set_master(vx, br), "attach", vx)
        && svd_check(ne_nl_set_bridge_port_options(vx), "configure port", vx);
    return svd.synced;
}

static bool
svd_delete_infrastructure(void)
{
    svd.synced = false;
    if (!svd_delete_link(EVPN_SVD_VXLAN) ||
        !svd_delete_link(EVPN_SVD_BRIDGE)) {
        return false;
    }
    svd.vxlan_link_port = 0;
    svd.vnifilter_enabled = false;
    return true;
}

static bool
svd_create_devices(struct maintained_evpn_entry_svd *me)
{
    struct neighbor_ovn_maintain_entry *e = &me->entry;
    const char *br = EVPN_SVD_BRIDGE;
    const char *vx = EVPN_SVD_VXLAN;
    const char *svi = e->br_if_name;
    uint16_t vid = me->vid;

    if (!svd_add(ne_nl_update_vlan(br, vid, NE_VLAN_BRIDGE_SELF, true), br) ||
        !svd_add(ne_nl_update_vlan(vx, vid, NE_VLAN_VXLAN_PORT, true), vx) ||
        (svd.vnifilter_enabled &&
         !svd_add(ne_nl_update_vni(vx, e->vni, true), vx)) ||
        !svd_add(ne_nl_update_vlan_tunnel(vx, vid, e->vni, true), vx)) {
        return false;
    }

    int err = ne_nl_create_vlan(svi, br, vid);
    host_if_monitor_invalidate(svi);
    if (!svd_add(err, svi) || !set_bridge_evpn_device_addr(e)) {
        return false;
    }
    if (e->create_vrf) {
        const char *vrf = e->vrf_if_name;
        err = ne_nl_create_vrf(vrf, e->vni);
        host_if_monitor_invalidate(vrf);
        if (!svd_add(err, vrf) ||
            !svd_check(ne_nl_set_master(svi, vrf), "attach", svi)) {
            return false;
        }
    }

    if (nrm_mode_FDB_is_set(e->redistribute_mode)) {
        const char *lo = e->lo_if_name;
        err = ne_nl_create_lo(lo);
        host_if_monitor_invalidate(lo);
        return svd_add(err, lo)
            && svd_check(ne_nl_set_master(lo, br), "attach", lo)
            && svd_add(ne_nl_update_vlan(lo, vid, NE_VLAN_DUMMY_PORT, true),
                       lo);
    }
    return true;
}

static bool
svd_delete_devices(struct maintained_evpn_entry_svd *me)
{
    const struct neighbor_ovn_maintain_entry *e = &me->entry;
    const char *br = EVPN_SVD_BRIDGE;
    const char *vx = EVPN_SVD_VXLAN;
    uint16_t vid = me->vid;

    me->synced = false;
    if ((nrm_mode_FDB_is_set(e->redistribute_mode) &&
         !svd_delete_link(e->lo_if_name)) ||
        !svd_delete_link(e->br_if_name) ||
        (e->create_vrf && !svd_delete_link(e->vrf_if_name))) {
        return false;
    }

    return svd_remove(ne_nl_update_vlan_tunnel(vx, vid, e->vni, false), vx)
        && (!svd.vnifilter_enabled ||
            svd_remove(ne_nl_update_vni(vx, e->vni, false), vx))
        && svd_remove(ne_nl_update_vlan(vx, vid, NE_VLAN_VXLAN_PORT, false),
                      vx)
        && svd_remove(ne_nl_update_vlan(br, vid, NE_VLAN_BRIDGE_SELF, false),
                      br);
}

/* Retain the VID until all per-VNI state has been removed. */
static void
svd_prune(bool all)
{
    struct maintained_evpn_entry_svd *me;
    HMAP_FOR_EACH_SAFE (me, node, &svd.entries) {
        if ((all || me->stale) && svd_delete_devices(me)) {
            bitmap_set0(svd.allocated_vids, me->vid);
            hmap_remove(&svd.entries, &me->node);
            free(me);
        }
    }
}

static void
svd_ensure_entry(const struct neighbor_ovn_maintain_entry *e)
{
    struct maintained_evpn_entry_svd *me = svd_find(e->vni);
    if (!me) {
        size_t vid = bitmap_scan(svd.allocated_vids, false, 1, VLAN_VID_MASK);
        if (vid == VLAN_VID_MASK) {
            VLOG_WARN_RL(&rl, "No free VLAN ID for VNI %"PRIu32, e->vni);
            return;
        }
        bitmap_set1(svd.allocated_vids, vid);
        me = xzalloc(sizeof *me);
        me->vid = vid;
        me->entry = *e;
        hmap_insert(&svd.entries, &me->node, hash_int(e->vni, 0));
    }
    if (!me->stale && !me->synced) {
        me->synced = svd_create_devices(me);
    }
}

static void
maintain_mvd_run(const struct vector *maintain_evpn)
{
    struct hmap old_maintained_evpn_entries =
        HMAP_INITIALIZER(&old_maintained_evpn_entries);
    hmap_swap(&maintained_evpn_entries, &old_maintained_evpn_entries);

    struct neighbor_ovn_maintain_entry *entry;
    VECTOR_FOR_EACH_PTR (maintain_evpn, entry) {
        if (entry->mainatain_mode != NEIGH_MAINTAIN_MVD ||
            svd_find(entry->vni)) {
            continue;
        }
        struct maintained_evpn_entry_mvd *me =
            maintained_evpn_entry_find(&old_maintained_evpn_entries,
                                        entry->vni);
        bool has_old = me != NULL;

        if (has_old) {
            hmap_remove(&old_maintained_evpn_entries, &me->node);
        } else {
            me = xzalloc(sizeof *me);
        }

        /* Start tracking the VNI before issuing any netlink call to be
         * responsible for deleting/updating its devices */
        hmap_insert(&maintained_evpn_entries, &me->node,
                    hash_int(entry->vni, 0));

        maintain_evpn_devices(entry, me, has_old);
    }

    struct maintained_evpn_entry_mvd *stale_me;
    HMAP_FOR_EACH_POP (stale_me, node, &old_maintained_evpn_entries) {
        if (evpn_delete_devices(&stale_me->entry)) {
            free(stale_me);
        } else {
            /* Deletion failed: keep tracking it so it's retried as stale
             * again on the next run (it's no longer in 'maintain_evpn').
             * Some devices may already be gone, so if the VNI comes back
             * before the teardown completes, the stack has to be repaired
             * rather than assumed to be in shape. */
            stale_me->synced = false;
            hmap_insert(&maintained_evpn_entries, &stale_me->node,
                        hash_int(stale_me->entry.vni, 0));
        }
    }

    hmap_destroy(&old_maintained_evpn_entries);
}

/* Both modes use the same VRF and dummy names.  Remove stale SVD entries
 * before creating MVD devices, and finish MVD cleanup before adding SVIs. */
static void
neighbor_exchange_maintain_evpn_run(const struct vector *maintain_evpn)
{
    struct maintained_evpn_entry_svd *me;
    HMAP_FOR_EACH (me, node, &svd.entries) {
        me->stale = true;
    }
    const struct neighbor_ovn_maintain_entry *first = NULL;
    struct neighbor_ovn_maintain_entry *e;
    VECTOR_FOR_EACH_PTR (maintain_evpn, e) {
        if (e->mainatain_mode != NEIGH_MAINTAIN_SVD) {
            continue;
        }
        if (!first || e->vni < first->vni) {
            first = e;
        }
    }

    /* The lowest local VNI determines the common settings if the CMS
     * supplies conflicting per-switch options. */
    bool reset = svd.vxlan_link_port &&
        (!first || !ipv6_addr_equals(&svd.local_ip, &first->local_ip) ||
         !eth_addr_equals(svd.rmac, first->br_config.lladdr) ||
         svd.fake_vxlan_port != first->fake_vxlan_port ||
         svd.vxlan_link_port != first->vxlan_link_port);
    /* Reapply mappings if a shared device disappeared. */
    if (svd.synced &&
        (!host_if_monitor_ifname_toindex(EVPN_SVD_BRIDGE) ||
         !host_if_monitor_ifname_toindex(EVPN_SVD_VXLAN))) {
        svd.synced = false;
    }
    if (!reset && first) {
        VECTOR_FOR_EACH_PTR (maintain_evpn, e) {
            if (e->mainatain_mode != NEIGH_MAINTAIN_SVD) {
                continue;
            }
            me = svd_find(e->vni);
            if (me && me->entry.create_vrf == e->create_vrf &&
                nrm_mode_FDB_is_set(me->entry.redistribute_mode) ==
                nrm_mode_FDB_is_set(e->redistribute_mode) &&
                ipv6_addr_equals(&first->local_ip, &e->local_ip) &&
                first->fake_vxlan_port == e->fake_vxlan_port) {
                me->stale = false;
                if (!svd.synced ||
                    !host_if_monitor_ifname_toindex(e->br_if_name) ||
                    (e->create_vrf &&
                     !host_if_monitor_ifname_toindex(e->vrf_if_name)) ||
                    (nrm_mode_FDB_is_set(e->redistribute_mode) &&
                     !host_if_monitor_ifname_toindex(e->lo_if_name))) {
                    me->synced = false;
                }
            }
        }
    }
    svd_prune(reset);
    bool ready = !reset || (hmap_is_empty(&svd.entries) &&
                            svd_delete_infrastructure());
    maintain_mvd_run(maintain_evpn);
    if (!ready || !first || !svd_ensure_infrastructure(first)) {
        return;
    }

    VECTOR_FOR_EACH_PTR (maintain_evpn, e) {
        if (e->mainatain_mode != NEIGH_MAINTAIN_SVD ||
            maintained_evpn_entry_find(&maintained_evpn_entries, e->vni)) {
            continue;
        }
        if (!ipv6_addr_equals(&svd.local_ip, &e->local_ip) ||
            svd.fake_vxlan_port != e->fake_vxlan_port) {
            VLOG_WARN_RL(&rl, "SVD VNI %"PRIu32" must use the same local IP "
                         "and VXLAN port as VNI %"PRIu32, e->vni, first->vni);
            continue;
        }
        svd_ensure_entry(e);
    }
}

void
neighbor_exchange_maintain_evpn_cleanup_all(void)
{
    svd_prune(true);
    if (svd.vxlan_link_port && hmap_is_empty(&svd.entries)) {
        svd_delete_infrastructure();
    }
    struct maintained_evpn_entry_mvd *me;
    HMAP_FOR_EACH (me, node, &maintained_evpn_entries) {
        evpn_delete_devices(&me->entry);
    }
}

void
neighbor_exchange_maintain_evpn_destroy(void)
{
    struct maintained_evpn_entry_mvd *me;
    HMAP_FOR_EACH_POP (me, node, &maintained_evpn_entries) {
        free(me);
    }
    hmap_destroy(&maintained_evpn_entries);
    struct maintained_evpn_entry_svd *se;
    HMAP_FOR_EACH_POP (se, node, &svd.entries) {
        free(se);
    }
    hmap_destroy(&svd.entries);
}

void
neighbor_exchange_run(const struct neighbor_exchange_ctx_in *n_ctx_in,
                      struct neighbor_exchange_ctx_out *n_ctx_out)
{
    /* Reset once for the whole run: errors hit while maintaining the EVPN
     * devices must survive into neighbor_exchange_status_run(), otherwise
     * the engine is never woken up to retry a failed or partial apply. */
    CLEAR_NEIGHBOR_EXCHANGE_NL_STATUS();

    neighbor_exchange_maintain_evpn_run(n_ctx_in->maintain_evpn);

    struct neighbor_interface_monitor *nim;

    struct sset if_names = SSET_INITIALIZER(&if_names);
    VECTOR_FOR_EACH (n_ctx_in->monitored_interfaces, nim) {
        sset_add(&if_names, nim->if_name);
    }
    if (svd.vxlan_link_port) {
        sset_add(&if_names, EVPN_SVD_BRIDGE);
        struct maintained_evpn_entry_svd *me;
        HMAP_FOR_EACH (me, node, &svd.entries) {
            if (me->entry.create_vrf) {
                sset_add(&if_names, me->entry.vrf_if_name);
            }
        }
    }
    host_if_monitor_update_watches(&if_names);
    sset_destroy(&if_names);

    bool svd_dumped = false;
    VECTOR_FOR_EACH (n_ctx_in->monitored_interfaces, nim) {
        /* All managed SVD VNIs share one FDB. */
        if (nim->svd) {
            if (svd_dumped || !svd.synced) {
                continue;
            }
            svd_dumped = true;
        }
        int32_t if_index = host_if_monitor_ifname_toindex(nim->if_name);

        if (!if_index) {
            continue;
        }

        struct vector received_neighbors =
            VECTOR_EMPTY_INITIALIZER(struct ne_nl_received_neigh);
        SET_NEIGHBOR_EXCHANGE_NL_STATUS(
            ne_nl_sync_neigh(nim->family, if_index, nim->type,
                             &nim->announced_neighbors, &received_neighbors)
        );

        struct ne_nl_received_neigh *ne;
        switch (nim->type) {
        case NEIGH_IFACE_BRIDGE:
            VECTOR_FOR_EACH_PTR (&received_neighbors, ne) {
                if (ne_is_valid_static_arp(ne)) {
                    if (!evpn_static_entry_find(n_ctx_out->static_arps,
                                                ne->lladdr, ne->addr,
                                                nim->vni, 0)) {
                        evpn_static_entry_add(n_ctx_out->static_arps,
                                              ne->lladdr, ne->addr,
                                              nim->vni, 0);
                    }
                }
            }
            break;
        case NEIGH_IFACE_VXLAN:
            VECTOR_FOR_EACH_PTR (&received_neighbors, ne) {
                uint32_t vni = nim->vni;
                if (nim->svd) {
                    struct maintained_evpn_entry_svd *me =
                        svd_find(ne->src_vni);
                    if (!me || !me->synced) {
                        continue;
                    }
                    vni = ne->src_vni;
                } else if (ne->src_vni && ne->src_vni != vni) {
                    continue;
                }
                if (ne_is_valid_remote_vtep(ne)) {
                    uint16_t port = ne->port ? ne->port : DEFAULT_VXLAN_PORT;
                    if (!evpn_remote_vtep_find(n_ctx_out->remote_vteps,
                                               &ne->addr, port, vni)) {
                        evpn_remote_vtep_add(n_ctx_out->remote_vteps, ne->addr,
                                             port, vni);
                    }
                }

                if (ne_is_valid_static_fdb(ne)) {
                    if (!evpn_static_entry_find(n_ctx_out->static_fdbs,
                                                ne->lladdr, ne->addr,
                                                vni, ne->nh_id)) {
                        evpn_static_entry_add(n_ctx_out->static_fdbs,
                                              ne->lladdr, ne->addr,
                                              vni, ne->nh_id);
                    }
                }
            }
            break;
        case NEIGH_IFACE_LOOPBACK:
            /* No learning from the loopback interface required. */
            break;
        case NEIGH_IFACE_UNSPECIFIED:
            OVS_NOT_REACHED();
        }

        vector_push(n_ctx_out->neighbor_table_watches, &if_index);
        vector_destroy(&received_neighbors);
    }
}

int
neighbor_exchange_status_run(void)
{
    return neighbor_exchange_nl_status;
}

void
evpn_remote_vteps_clear(struct hmap *remote_vteps)
{
    struct evpn_remote_vtep *vtep;
    HMAP_FOR_EACH_POP (vtep, hmap_node, remote_vteps) {
        free(vtep);
    }
}

void
evpn_remote_vtep_list(struct unixctl_conn *conn, int argc OVS_UNUSED,
                      const char *argv[] OVS_UNUSED, void *data_)
{
    struct hmap *remote_vteps = data_;
    struct ds ds = DS_EMPTY_INITIALIZER;

    struct evpn_remote_vtep *vtep;
    HMAP_FOR_EACH (vtep, hmap_node, remote_vteps) {
        ds_put_cstr(&ds, "IP: ");
        ipv6_format_mapped(&vtep->ip, &ds);
        ds_put_format(&ds, ", port: %"PRIu16", vni: %"PRIu32"\n",
                      vtep->port, vtep->vni);
    }

    unixctl_command_reply(conn, ds_cstr_ro(&ds));
    ds_destroy(&ds);
}

void
evpn_static_entries_clear(struct hmap *static_entries)
{
    struct evpn_static_entry *e;
    HMAP_FOR_EACH_POP (e, hmap_node, static_entries) {
        free(e);
    }
}

static void
evpn_remote_vtep_add(struct hmap *remote_vteps, struct in6_addr ip,
                     uint16_t port, uint32_t vni)
{
    struct evpn_remote_vtep *vtep = xmalloc(sizeof *vtep);
    *vtep = (struct evpn_remote_vtep) {
        .ip = ip,
        .port = port,
        .vni = vni,
    };

    hmap_insert(remote_vteps, &vtep->hmap_node,
                evpn_remote_vtep_hash(&ip, port, vni));
}

static struct evpn_remote_vtep *
evpn_remote_vtep_find(const struct hmap *remote_vteps,
                      const struct in6_addr *ip,
                      uint16_t port, uint32_t vni)
{
    uint32_t hash = evpn_remote_vtep_hash(ip, port, vni);

    struct evpn_remote_vtep *vtep;
    HMAP_FOR_EACH_WITH_HASH (vtep, hmap_node, hash, remote_vteps) {
        if (ipv6_addr_equals(&vtep->ip, ip) &&
            vtep->port == port && vtep->vni == vni) {
            return vtep;
        }
    }

    return NULL;
}

static uint32_t
evpn_remote_vtep_hash(const struct in6_addr *ip, uint16_t port,
                      uint32_t vni)
{
    uint32_t hash = 0;
    hash = hash_add_in6_addr(hash, ip);
    hash = hash_add(hash, port);
    hash = hash_add(hash, vni);

    return hash_finish(hash, 14);
}

static void
evpn_static_entry_add(struct hmap *static_entries, struct eth_addr mac,
                      struct in6_addr ip, uint32_t vni, uint32_t nh_id)
{
    struct evpn_static_entry *e = xmalloc(sizeof *e);
    *e = (struct evpn_static_entry) {
        .mac = mac,
        .ip = ip,
        .vni = vni,
        .nh_id = nh_id,
    };

    hmap_insert(static_entries, &e->hmap_node,
                evpn_static_entry_hash(&mac, &ip, vni, nh_id));
}

static struct evpn_static_entry *
evpn_static_entry_find(const struct hmap *static_entries, struct eth_addr mac,
                       struct in6_addr ip, uint32_t vni, uint32_t nh_id)
{
    uint32_t hash = evpn_static_entry_hash(&mac, &ip, vni, nh_id);

    struct evpn_static_entry *e;
    HMAP_FOR_EACH_WITH_HASH (e, hmap_node, hash, static_entries) {
        if (eth_addr_equals(e->mac, mac) &&
            ipv6_addr_equals(&e->ip, &ip) &&
            e->vni == vni &&
            e->nh_id == nh_id) {
            return e;
        }
    }

    return NULL;
}

static uint32_t
evpn_static_entry_hash(const struct eth_addr *mac, const struct in6_addr *ip,
                       uint32_t vni, uint32_t nh_id)
{
    uint32_t hash = 0;
    hash = hash_bytes(mac, sizeof *mac, hash);
    hash = hash_add_in6_addr(hash, ip);
    hash = hash_add(hash, vni);
    hash = hash_add(hash, nh_id);

    return hash_finish(hash, 30);
}
