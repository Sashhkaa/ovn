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
#include "timeval.h"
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

/* Retry failed Netlink operations at most once per second in the absence
 * of other engine inputs. */
static long long int neighbor_exchange_retry_at;
static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(5, 20);

struct neighbor_snapshot {
    struct hmap_node node;
    uint64_t link_generation;
    enum neighbor_family family;
    enum neighbor_interface_type type;
    uint32_t vni;
    struct vector learned;
    bool seen;
};

static struct neighbor_snapshot *
neighbor_snapshot_get(struct hmap *snapshots,
                      const struct neighbor_interface_monitor *nim,
                      uint64_t link_generation)
{
    uint32_t hash = hash_3words(nim->family, nim->type, nim->vni);
    hash = hash_uint64_basis(link_generation, hash);
    struct neighbor_snapshot *snapshot;
    HMAP_FOR_EACH_WITH_HASH (snapshot, node, hash, snapshots) {
        if (snapshot->link_generation == link_generation
            && snapshot->family == nim->family && snapshot->type == nim->type
            && snapshot->vni == nim->vni) {
            return snapshot;
        }
    }

    snapshot = xmalloc(sizeof *snapshot);
    *snapshot = (struct neighbor_snapshot) {
        .link_generation = link_generation,
        .family = nim->family,
        .type = nim->type,
        .vni = nim->vni,
        .learned = VECTOR_EMPTY_INITIALIZER(struct ne_nl_received_neigh),
    };
    hmap_insert(snapshots, &snapshot->node, hash);
    return snapshot;
}

static void
neighbor_snapshot_destroy(struct neighbor_snapshot *snapshot)
{
    vector_destroy(&snapshot->learned);
    free(snapshot);
}

void
neighbor_exchange_snapshots_clear(struct hmap *snapshots)
{
    struct neighbor_snapshot *snapshot;
    HMAP_FOR_EACH_POP (snapshot, node, snapshots) {
        neighbor_snapshot_destroy(snapshot);
    }
}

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
        ok = false;
    }

    error = ne_nl_delete_iface(entry->vxlan_if_name);
    if (error && error != ENODEV) {
        VLOG_WARN_RL(&rl, "Unable to delete VXLAN interface %s: %s",
                     entry->vxlan_if_name, ovs_strerror(error));
        ok = false;
    }

    error = ne_nl_delete_iface(entry->vrf_if_name);
    if (error && error != ENODEV) {
        VLOG_WARN_RL(&rl, "Unable to delete vrf interface %s: %s",
                     entry->vrf_if_name, ovs_strerror(error));
        ok = false;
    }

    error = ne_nl_delete_iface(entry->lo_if_name);
    if (error && error != ENODEV) {
        VLOG_WARN_RL(&rl, "Unable to delete dummy interface %s: %s",
                     entry->lo_if_name, ovs_strerror(error));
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
             entry->ovs_vxlan_port);
    int32_t link_ifindex = ne_nl_ifindex_get(link_dev);
    int err;
    bool ok = true;

    if (link_ifindex <= 0) {
        VLOG_WARN_RL(&rl,
                     "Unable to find EVPN VXLAN link interface %s",
                     link_dev);
        return false;
    }

    if (entry->br_config.has_addr
        && nrm_mode_IP_is_set(entry->redistribute_mode)) {
        err = ne_nl_create_vrf(entry->vrf_if_name, entry->vni);
        if (err && err != EEXIST) {
            VLOG_WARN_RL(&rl,
                         "Unable to create VRF %s for datapath %s",
                         entry->vrf_if_name, ovs_strerror(err));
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
        ok = false;
    }

    err = ne_nl_create_bridge(entry->br_if_name);
    if (err && err != EEXIST) {
        VLOG_WARN_RL(&rl,
                     "Unable to create bridge interface %s for "
                     "VNI %"PRIu32": %s",
                     entry->br_if_name, entry->vni, ovs_strerror(err));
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
            ok = false;
        }
        err = ne_nl_set_master(entry->lo_if_name, entry->br_if_name);
        if (err) {
            VLOG_WARN_RL(&rl, "Unable to enslave %s to bridge %s: %s",
                         entry->lo_if_name, entry->br_if_name,
                         ovs_strerror(err));
            ok = false;
        }
    }

    err = ne_nl_set_master(entry->vxlan_if_name, entry->br_if_name);
    if (err) {
        VLOG_WARN_RL(&rl, "Unable to enslave %s to bridge %s: %s",
                     entry->vxlan_if_name, entry->br_if_name,
                     ovs_strerror(err));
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
           old_entry->ovs_vxlan_port != entry->ovs_vxlan_port ||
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
};

struct maintained_svd_data {
    struct hmap entries;
    unsigned long allocated_vids[BITMAP_N_LONGS(VLAN_VID_MASK)];
    struct in6_addr local_ip;
    struct svd_config config;
    bool synced;
};

static struct maintained_svd_data svd = {
    .entries = HMAP_INITIALIZER(&svd.entries),
};

static struct maintained_evpn_entry_svd *
svd_find(const struct hmap *entries, uint32_t vni)
{
    struct maintained_evpn_entry_svd *me;
    HMAP_FOR_EACH_WITH_HASH (me, node, hash_int(vni, 0), entries) {
        if (me->entry.vni == vni) {
            return me;
        }
    }
    return NULL;
}

static int
svd_delete_link(const char *name)
{
    int err = ne_nl_delete_iface(name);
    host_if_monitor_invalidate(name);
    return err == ENODEV ? 0 : err;
}

static int
svd_ensure_infrastructure(const struct svd_config *config,
                          const struct in6_addr *local_ip)
{
    char parent[IFNAMSIZ];
    snprintf(parent, sizeof parent, "vxlan_sys_%"PRIu16,
             config->ovs_vxlan_port);
    int32_t index = ne_nl_ifindex_get(parent);
    if (!index) {
        return ENODEV;
    }

    /* Track even a partially created stack for cleanup. */
    svd.local_ip = *local_ip;
    svd.config = *config;

    const char *br = EVPN_SVD_BRIDGE;
    const char *vx = EVPN_SVD_VXLAN;
    int err = ne_nl_create_svd_bridge(br);
    host_if_monitor_invalidate(br);
    if (err && err != EEXIST) {
        return err;
    }
    err = ne_nl_set_iface_mac_addr(br, &svd.config.rmac);
    if (err) {
        return err;
    }

    err = ne_nl_create_svd_vxlan(vx, &svd.local_ip, svd.config.fake_vxlan_port,
                                 index);
    host_if_monitor_invalidate(vx);
    if (err && err != EEXIST) {
        return err;
    }
    err = ne_nl_set_master(vx, br);
    if (err) {
        return err;
    }
    err = ne_nl_set_bridge_port_options(vx);
    svd.synced = !err;
    return err;
}

static int
svd_delete_infrastructure(void)
{
    svd.synced = false;
    int err = svd_delete_link(EVPN_SVD_VXLAN);
    if (err) {
        return err;
    }
    err = svd_delete_link(EVPN_SVD_BRIDGE);
    if (err) {
        return err;
    }
    svd.config = (struct svd_config) { 0 };
    return 0;
}

static int
svd_create_devices(struct maintained_evpn_entry_svd *me)
{
    const struct neighbor_ovn_maintain_entry *e = &me->entry;
    const char *br = EVPN_SVD_BRIDGE;
    const char *vx = EVPN_SVD_VXLAN;
    const char *svi = e->br_if_name;
    uint16_t vid = me->vid;

    int err = ne_nl_update_vlan(br, vid, NE_VLAN_BRIDGE_SELF, true);
    if (err && err != EEXIST) {
        return err;
    }
    err = ne_nl_update_vlan(vx, vid, NE_VLAN_VXLAN_PORT, true);
    if (err && err != EEXIST) {
        return err;
    }
    err = ne_nl_update_vlan_tunnel(vx, vid, e->vni, true);
    if (err && err != EEXIST) {
        return err;
    }

    err = ne_nl_create_vlan(svi, br, vid);
    host_if_monitor_invalidate(svi);
    if (err && err != EEXIST) {
        return err;
    }
    err = ne_nl_set_iface_mac_addr(svi, &svd.config.rmac);
    if (err) {
        return err;
    }
    if (e->create_vrf) {
        const char *vrf = e->vrf_if_name;
        err = ne_nl_create_vrf(vrf, e->vni);
        host_if_monitor_invalidate(vrf);
        if (err && err != EEXIST) {
            return err;
        }
        err = ne_nl_set_master(svi, vrf);
        if (err) {
            return err;
        }
    }

    if (nrm_mode_FDB_is_set(e->redistribute_mode)) {
        const char *lo = e->lo_if_name;
        err = ne_nl_create_lo(lo);
        host_if_monitor_invalidate(lo);
        if (err && err != EEXIST) {
            return err;
        }
        err = ne_nl_set_master(lo, br);
        if (err) {
            return err;
        }
        err = ne_nl_update_vlan(lo, vid, NE_VLAN_DUMMY_PORT, true);
        if (err && err != EEXIST) {
            return err;
        }
    }
    return 0;
}

static int
svd_delete_devices(struct maintained_evpn_entry_svd *me)
{
    const struct neighbor_ovn_maintain_entry *e = &me->entry;
    const char *vx = EVPN_SVD_VXLAN;
    uint16_t vid = me->vid;
    int err;

    me->synced = false;
    if (nrm_mode_FDB_is_set(e->redistribute_mode)) {
        err = svd_delete_link(e->lo_if_name);
        if (err) {
            return err;
        }
    }
    err = svd_delete_link(e->br_if_name);
    if (err) {
        return err;
    }
    if (e->create_vrf) {
        err = svd_delete_link(e->vrf_if_name);
        if (err) {
            return err;
        }
    }

    err = ne_nl_update_vlan_tunnel(vx, vid, e->vni, false);
    if (err && err != ENODEV) {
        return err;
    }
    err = ne_nl_update_vlan(vx, vid, NE_VLAN_VXLAN_PORT, false);
    if (err && err != ENODEV) {
        return err;
    }
    err = ne_nl_update_vlan(EVPN_SVD_BRIDGE, vid, NE_VLAN_BRIDGE_SELF, false);
    return err == ENODEV ? 0 : err;
}

static bool
svd_devices_match(const struct maintained_evpn_entry_svd *me,
                  const struct neighbor_ovn_maintain_entry *e)
{
    return me->entry.create_vrf == e->create_vrf &&
           nrm_mode_FDB_is_set(me->entry.redistribute_mode) ==
           nrm_mode_FDB_is_set(e->redistribute_mode);
}

/* Keep reusable entries and their VIDs while any VNI uses the current IP. */
static bool
svd_reconcile_entries(const struct vector *maintain_evpn, bool *reset)
{
    struct hmap old_entries = HMAP_INITIALIZER(&old_entries);
    hmap_swap(&svd.entries, &old_entries);

    struct maintained_evpn_entry_svd *me;
    if (!*reset && svd.config.ovs_vxlan_port) {
        bool ip_in_use = false;
        struct neighbor_ovn_maintain_entry *e;
        VECTOR_FOR_EACH_PTR (maintain_evpn, e) {
            if (e->mainatain_mode != NEIGH_MAINTAIN_SVD ||
                !ipv6_addr_equals(&svd.local_ip, &e->local_ip)) {
                continue;
            }
            ip_in_use = true;
            me = svd_find(&old_entries, e->vni);
            if (me && svd_devices_match(me, e)) {
                hmap_remove(&old_entries, &me->node);
                hmap_insert(&svd.entries, &me->node, hash_int(e->vni, 0));
                if (!svd.synced ||
                    !host_if_monitor_get_link(e->br_if_name).if_index ||
                    (nrm_mode_FDB_is_set(e->redistribute_mode) &&
                     !host_if_monitor_get_link(e->lo_if_name).if_index)) {
                    me->synced = false;
                }
            }
        }
        *reset = !ip_in_use;
    }

    bool ok = true;
    HMAP_FOR_EACH_POP (me, node, &old_entries) {
        int err = svd_delete_devices(me);
        if (err) {
            VLOG_WARN_RL(&rl, "Failed to remove SVD VNI %"PRIu32": %s",
                         me->entry.vni, ovs_strerror(err));
            /* Keep the VID reserved until teardown succeeds. */
            hmap_insert(&svd.entries, &me->node, hash_int(me->entry.vni, 0));
            ok = false;
        } else {
            bitmap_set0(svd.allocated_vids, me->vid);
            free(me);
        }
    }
    hmap_destroy(&old_entries);
    return ok;
}

static bool
svd_ensure_entry(const struct neighbor_ovn_maintain_entry *e)
{
    struct maintained_evpn_entry_svd *me = svd_find(&svd.entries, e->vni);
    if (!me) {
        size_t vid = bitmap_scan(svd.allocated_vids, false, 1, VLAN_VID_MASK);
        if (vid == VLAN_VID_MASK) {
            VLOG_WARN_RL(&rl, "No free VLAN ID for VNI %"PRIu32, e->vni);
            return true; /* Retry when the configuration changes. */
        }
        bitmap_set1(svd.allocated_vids, vid);
        me = xzalloc(sizeof *me);
        me->vid = vid;
        me->entry = *e;
        hmap_insert(&svd.entries, &me->node, hash_int(e->vni, 0));
    }
    /* A failed teardown can leave the old configuration in the cache. */
    if (!me->synced && svd_devices_match(me, e)) {
        int err = svd_create_devices(me);
        if (err) {
            VLOG_WARN_RL(&rl, "Failed to configure SVD VNI %"PRIu32": %s",
                         e->vni, ovs_strerror(err));
            return false;
        }
        me->synced = true;
    }
    return me->synced;
}

static bool
maintain_mvd_run(const struct vector *maintain_evpn)
{
    bool retry = false;
    struct hmap old_maintained_evpn_entries =
        HMAP_INITIALIZER(&old_maintained_evpn_entries);
    hmap_swap(&maintained_evpn_entries, &old_maintained_evpn_entries);

    struct neighbor_ovn_maintain_entry *entry;
    VECTOR_FOR_EACH_PTR (maintain_evpn, entry) {
        if (entry->mainatain_mode != NEIGH_MAINTAIN_MVD ||
            svd_find(&svd.entries, entry->vni)) {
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
        retry |= !me->synced;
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
            retry = true;
            hmap_insert(&maintained_evpn_entries, &stale_me->node,
                        hash_int(stale_me->entry.vni, 0));
        }
    }

    hmap_destroy(&old_maintained_evpn_entries);
    return retry;
}

static bool
maintain_svd(const struct vector *maintain_evpn,
             const struct svd_config *config)
{
    bool retry = false;
    struct neighbor_ovn_maintain_entry *e;
    VECTOR_FOR_EACH_PTR (maintain_evpn, e) {
        if (e->mainatain_mode != NEIGH_MAINTAIN_SVD ||
            maintained_evpn_entry_find(&maintained_evpn_entries, e->vni)) {
            continue;
        }
        if (svd.config.ovs_vxlan_port &&
            !ipv6_addr_equals(&svd.local_ip, &e->local_ip)) {
            VLOG_WARN_RL(&rl, "SVD VNI %"PRIu32" has a different local IP "
                         "from the shared VXLAN device", e->vni);
            continue;
        }
        if (!svd.synced) {
            int err = svd_ensure_infrastructure(config, &e->local_ip);
            if (err) {
                VLOG_WARN_RL(&rl, "Failed to configure SVD infrastructure: %s",
                             ovs_strerror(err));
                return true;
            }
        }
        retry |= !svd_ensure_entry(e);
    }
    return retry;
}

/* Both modes use the same VRF and dummy names.  Remove stale SVD entries
 * before creating MVD devices, and finish MVD cleanup before adding SVIs. */
static bool
neighbor_exchange_maintain_evpn_run(const struct vector *maintain_evpn,
                                    const struct svd_config *config)
{
    bool required = config && config->ovs_vxlan_port;
    bool reset = svd.config.ovs_vxlan_port &&
        (!required || !eth_addr_equals(svd.config.rmac, config->rmac) ||
         svd.config.fake_vxlan_port != config->fake_vxlan_port ||
         svd.config.ovs_vxlan_port != config->ovs_vxlan_port);
    /* Reapply mappings if the shared VXLAN device disappeared. */
    if (svd.synced && !host_if_monitor_get_link(EVPN_SVD_VXLAN).if_index) {
        svd.synced = false;
    }
    bool retry = !svd_reconcile_entries(maintain_evpn, &reset);
    bool ready = !reset;
    if (reset && hmap_is_empty(&svd.entries)) {
        int err = svd_delete_infrastructure();
        if (err) {
            VLOG_WARN_RL(&rl, "Failed to remove SVD infrastructure: %s",
                         ovs_strerror(err));
        }
        ready = !err;
    }
    retry |= maintain_mvd_run(maintain_evpn);
    if (!ready || !required) {
        return retry || !ready;
    }

    retry |= maintain_svd(maintain_evpn, config);
    return retry;
}

void
neighbor_exchange_maintain_evpn_cleanup_all(void)
{
    bool reset = true;
    svd_reconcile_entries(NULL, &reset);
    if (svd.config.ovs_vxlan_port && hmap_is_empty(&svd.entries)) {
        int err = svd_delete_infrastructure();
        if (err) {
            VLOG_WARN_RL(&rl, "Failed to remove SVD infrastructure: %s",
                         ovs_strerror(err));
        }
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
    bool retry = n_ctx_in->maintain_evpn
                 && neighbor_exchange_maintain_evpn_run(
                     n_ctx_in->maintain_evpn, n_ctx_in->svd_config);

    struct neighbor_interface_monitor *nim;

    struct sset if_names = SSET_INITIALIZER(&if_names);
    VECTOR_FOR_EACH (n_ctx_in->monitored_interfaces, nim) {
        sset_add(&if_names, nim->if_name);
    }
    host_if_monitor_update_watches(&if_names);
    sset_destroy(&if_names);

    evpn_remote_vteps_clear(n_ctx_out->remote_vteps);
    evpn_static_entries_clear(n_ctx_out->static_fdbs);
    evpn_static_entries_clear(n_ctx_out->static_arps);
    vector_clear(n_ctx_out->neighbor_table_watches);

    VECTOR_FOR_EACH (n_ctx_in->monitored_interfaces, nim) {
        struct host_if_monitor_link link =
            host_if_monitor_get_link(nim->if_name);
        if (!link.if_index) {
            continue;
        }

        struct vector received_neighbors =
            VECTOR_EMPTY_INITIALIZER(struct ne_nl_received_neigh);
        bool dump_failed;
        int error = ne_nl_sync_neigh(nim->family, link.if_index, nim->type,
                                    &nim->announced_neighbors,
                                    &received_neighbors, &dump_failed);
        retry |= error != 0;

        struct neighbor_snapshot *snapshot =
            neighbor_snapshot_get(n_ctx_out->snapshots, nim, link.generation);
        snapshot->seen = true;
        /* A successful empty dump supersedes the previous observations.
         * Add/delete errors still leave us with a usable dump. */
        if (!dump_failed) {
            vector_destroy(&snapshot->learned);
            snapshot->learned = vector_steal(&received_neighbors);
        }
        vector_destroy(&received_neighbors);

        struct ne_nl_received_neigh *ne;
        switch (nim->type) {
        case NEIGH_IFACE_BRIDGE:
            VECTOR_FOR_EACH_PTR (&snapshot->learned, ne) {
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
            VECTOR_FOR_EACH_PTR (&snapshot->learned, ne) {
                if (ne_is_valid_remote_vtep(ne)) {
                    uint16_t port = ne->port ? ne->port : DEFAULT_VXLAN_PORT;
                    if (!evpn_remote_vtep_find(n_ctx_out->remote_vteps,
                                               &ne->addr, port, nim->vni)) {
                        evpn_remote_vtep_add(n_ctx_out->remote_vteps, ne->addr,
                                             port, nim->vni);
                    }
                }

                if (ne_is_valid_static_fdb(ne)) {
                    if (!evpn_static_entry_find(n_ctx_out->static_fdbs,
                                                ne->lladdr, ne->addr,
                                                nim->vni, ne->nh_id)) {
                        evpn_static_entry_add(n_ctx_out->static_fdbs,
                                              ne->lladdr, ne->addr,
                                              nim->vni, ne->nh_id);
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

        vector_push(n_ctx_out->neighbor_table_watches, &link.if_index);
    }

    struct neighbor_snapshot *snapshot;
    HMAP_FOR_EACH_SAFE (snapshot, node, n_ctx_out->snapshots) {
        if (!snapshot->seen) {
            hmap_remove(n_ctx_out->snapshots, &snapshot->node);
            neighbor_snapshot_destroy(snapshot);
        } else {
            snapshot->seen = false;
        }
    }

    neighbor_exchange_retry_at = retry ? time_msec() + 1000 : 0;
    if (retry) {
        poll_timer_wait_until(neighbor_exchange_retry_at);
    }
}

bool
neighbor_exchange_retry_due(void)
{
    if (!neighbor_exchange_retry_at) {
        return false;
    }
    if (time_msec() >= neighbor_exchange_retry_at) {
        return true;
    }
    poll_timer_wait_until(neighbor_exchange_retry_at);
    return false;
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
