/*
 * Copyright (c) 2025 Canonical, Ltd.
 * Copyright (c) 2025, STACKIT GmbH & Co. KG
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
#include <net/if.h>
#include <stdbool.h>

#include "hmapx.h"
#include "simap.h"
#include "openvswitch/poll-loop.h"
#include "openvswitch/vlog.h"
#include "openvswitch/list.h"

#include "lib/ovn-sb-idl.h"

#include "binding.h"
#include "ha-chassis.h"
#include "local_data.h"
#include "nexthop-exchange.h"
#include "route.h"
#include "route-exchange.h"
#include "route-exchange-netlink.h"

VLOG_DEFINE_THIS_MODULE(route_exchange);
static struct vlog_rate_limit rl = VLOG_RATE_LIMIT_INIT(5, 20);

struct maintained_route_table_entry {
    struct hmap_node node;
    uint32_t table_id;
};

/* What route_exchange knows about one kernel routing table it syncs. */
struct route_table_state {
    struct hmap_node node;
    uint32_t table_id;
    /* Routes of the table OVN learns from (struct re_nl_cached_route). */
    struct hmap learned_routes;
    /* Ids (struct nexthop_id_node) of the kernel nexthop objects those routes
     * resolve through.  A change to any other nexthop object cannot affect
     * what OVN learned from this table. */
    struct hmap referenced_nhids;
};

struct route_exchange_state {
    /* Contains 'struct route_table_state', by table id. */
    struct hmap tables;
};

static struct hmap _maintained_route_tables =
    HMAP_INITIALIZER(&_maintained_route_tables);
static struct simap _maintained_vrfs = SIMAP_INITIALIZER(&_maintained_vrfs);

struct route_entry {
    struct hmap_node hmap_node;

    const struct sbrec_learned_route *sb_route;
    bool stale;
};

static uint32_t
maintained_route_table_hash(uint32_t table_id)
{
    return hash_int(table_id, 0);
}

static bool
maintained_route_table_contains(uint32_t table_id)
{
    uint32_t hash = maintained_route_table_hash(table_id);
    struct maintained_route_table_entry *mrt;
    HMAP_FOR_EACH_WITH_HASH (mrt, node, hash,
                             &_maintained_route_tables) {
        if (mrt->table_id == table_id) {
            return true;
        }
    }
    return false;
}

static void
maintained_route_table_add(uint32_t table_id)
{
    if (maintained_route_table_contains(table_id)) {
        return;
    }
    uint32_t hash = maintained_route_table_hash(table_id);
    struct maintained_route_table_entry *mrt = xmalloc(sizeof *mrt);
    mrt->table_id = table_id;
    hmap_insert(&_maintained_route_tables, &mrt->node, hash);
}

static struct route_table_state *
route_table_state_find(const struct route_exchange_state *state,
                       uint32_t table_id)
{
    struct route_table_state *rt;
    HMAP_FOR_EACH_WITH_HASH (rt, node, maintained_route_table_hash(table_id),
                             &state->tables) {
        if (rt->table_id == table_id) {
            return rt;
        }
    }

    return NULL;
}

static struct route_table_state *
route_table_state_get(struct route_exchange_state *state, uint32_t table_id)
{
    struct route_table_state *rt = route_table_state_find(state, table_id);
    if (rt) {
        return rt;
    }

    rt = xmalloc(sizeof *rt);
    rt->table_id = table_id;
    hmap_init(&rt->learned_routes);
    hmap_init(&rt->referenced_nhids);
    hmap_insert(&state->tables, &rt->node,
                maintained_route_table_hash(table_id));

    return rt;
}

static void
route_table_state_destroy(struct route_exchange_state *state,
                          struct route_table_state *rt)
{
    hmap_remove(&state->tables, &rt->node);
    re_nl_cached_routes_clear(&rt->learned_routes);
    hmap_destroy(&rt->learned_routes);
    nexthop_ids_clear(&rt->referenced_nhids);
    hmap_destroy(&rt->referenced_nhids);
    free(rt);
}

struct route_exchange_state *
route_exchange_state_create(void)
{
    struct route_exchange_state *state = xmalloc(sizeof *state);

    hmap_init(&state->tables);
    return state;
}

void
route_exchange_state_destroy(struct route_exchange_state *state)
{
    struct route_table_state *rt;
    HMAP_FOR_EACH_SAFE (rt, node, &state->tables) {
        route_table_state_destroy(state, rt);
    }

    hmap_destroy(&state->tables);
    free(state);
}

static struct route_entry *
route_add_entry(struct hmap *routes,
                const struct sbrec_learned_route *sb_route,
                bool stale)
{
    struct route_entry *route_e = xmalloc(sizeof *route_e);
    *route_e = (struct route_entry) {
        .sb_route = sb_route,
        .stale = stale,
    };

    uint32_t hash = uuid_hash(&sb_route->datapath->header_.uuid);
    hash = hash_string(sb_route->logical_port->logical_port, hash);
    hash = hash_string(sb_route->ip_prefix, hash);

    hmap_insert(routes, &route_e->hmap_node, hash);
    return route_e;
}

static struct route_entry *
route_lookup(struct hmap *route_map,
             const struct sbrec_datapath_binding *sb_db,
             const struct sbrec_port_binding *logical_port,
             const char *ip_prefix, const char *nexthop)
{
    struct route_entry *route_e;
    uint32_t hash;

    hash = uuid_hash(&sb_db->header_.uuid);
    hash = hash_string(logical_port->logical_port, hash);
    hash = hash_string(ip_prefix, hash);

    HMAP_FOR_EACH_WITH_HASH (route_e, hmap_node, hash, route_map) {
        if (route_e->sb_route->datapath != sb_db) {
            continue;
        }
        if (route_e->sb_route->logical_port != logical_port) {
            continue;
        }
        if (strcmp(route_e->sb_route->ip_prefix, ip_prefix)) {
            continue;
        }
        if (strcmp(route_e->sb_route->nexthop, nexthop)) {
            continue;
        }

        return route_e;
    }

    return NULL;
}

static void
sb_sync_learned_routes(const struct vector *learned_routes,
                       const struct sbrec_datapath_binding *datapath,
                       const struct sbrec_dynamic_routing_vrf *vrf,
                       const struct smap *bound_ports,
                       struct ovsdb_idl_txn *ovnsb_idl_txn,
                       struct ovsdb_idl_index *sbrec_port_binding_by_name,
                       struct ovsdb_idl_index *lr_by_dp_vrf,
                       bool *sb_changes_pending,
                       const struct sbrec_chassis *chassis)
{
    struct hmap sync_routes = HMAP_INITIALIZER(&sync_routes);
    const struct sbrec_learned_route *sb_route;
    struct hmapx lrp_with_dr_port_name =
        HMAPX_INITIALIZER(&lrp_with_dr_port_name);

    struct sbrec_learned_route *filter =
        sbrec_learned_route_index_init_row(lr_by_dp_vrf);
    sbrec_learned_route_index_set_datapath(filter, datapath);
    if (vrf) {
        sbrec_learned_route_index_set_vrf(filter, vrf);
    }
    SBREC_LEARNED_ROUTE_FOR_EACH_EQUAL (sb_route, filter,
                                        lr_by_dp_vrf) {
        const struct sbrec_port_binding *cr_pb =
            lport_get_cr_port(sbrec_port_binding_by_name,
                              sb_route->logical_port, NULL);
        struct route_entry *route_e = NULL;

        /* Collect the set of unique logical ports we learned routes on. The
         * (potentially expensive) dynamic-routing-port-name lookups are
         * postponed until after the loop so that they are performed once per
         * logical port instead of once per learned route. */
        hmapx_add(&lrp_with_dr_port_name,
                  CONST_CAST(void *, sb_route->logical_port));

        if (sb_route->logical_port->chassis == chassis ||
            (cr_pb && cr_pb->chassis == chassis)) {
            route_e = route_add_entry(&sync_routes, sb_route, vrf != NULL);
        }

        /* If the port is not local we don't care about it.
         * Some other ovn-controller will handle it.
         * We may not use smap_get since the value might be validly NULL. */
        if (!smap_get_node(bound_ports,
                           sb_route->logical_port->logical_port)) {
            continue;
        }
        if (route_e) {
            route_e->stale = true;
            continue;
        }
        route_add_entry(&sync_routes, sb_route, true);
    }
    sbrec_learned_route_index_destroy_row(filter);

    /* Drop the logical ports that don't have a dynamic-routing-port-name set,
     * either directly or via their distributed gateway port. */
    struct hmapx_node *lrp_node;
    HMAPX_FOR_EACH_SAFE (lrp_node, &lrp_with_dr_port_name) {
        const struct sbrec_port_binding *lrp = lrp_node->data;
        const struct sbrec_port_binding *cr_pb =
            lport_get_cr_port(sbrec_port_binding_by_name, lrp, NULL);
        const char *dynamic_routing_port_name =
            smap_get(&lrp->options, "dynamic-routing-port-name");
        if (!dynamic_routing_port_name && cr_pb) {
            dynamic_routing_port_name =
                smap_get(&cr_pb->options, "dynamic-routing-port-name");
        }
        if (!dynamic_routing_port_name) {
            hmapx_delete(&lrp_with_dr_port_name, lrp_node);
        }
    }

    if (!hmapx_is_empty(&lrp_with_dr_port_name)) {
        struct route_entry *route_e;
        HMAP_FOR_EACH (route_e, hmap_node, &sync_routes) {
            if (!hmapx_contains(&lrp_with_dr_port_name,
                                route_e->sb_route->logical_port)) {
                route_e->stale = true;
            }
        }
    }
    hmapx_destroy(&lrp_with_dr_port_name);

    bool no_vrf_learning = vrf && smap_get_bool(
        &vrf->options, "dynamic-routing-no-learning", false);
    struct re_nl_received_route_node *learned_route;
    VECTOR_FOR_EACH_PTR (learned_routes, learned_route) {
        if (no_vrf_learning) {
            break;
        }
        char *ip_prefix = normalize_v46_prefix(&learned_route->prefix,
                                               learned_route->plen);
        char *nexthop = normalize_v46(&learned_route->nexthop);

        struct smap_node *port_node;
        SMAP_FOR_EACH (port_node, bound_ports) {
            /* The user specified an ifname, but we learned it on a different
             * port. */
            if (port_node->value && strcmp(port_node->value,
                                           learned_route->ifname)) {
                continue;
            }

            const struct sbrec_port_binding *logical_port =
                lport_lookup_by_name(sbrec_port_binding_by_name,
                                     port_node->key);
            if (!logical_port) {
                continue;
            }

            bool no_learning = smap_get_bool(&logical_port->options,
                                             "dynamic-routing-no-learning",
                                             false);
            if (no_learning) {
                continue;
            }

            struct route_entry *route_e =
                route_lookup(&sync_routes, datapath,
                             logical_port, ip_prefix, nexthop);
            if (route_e) {
                route_e->stale = false;
            } else {
                if (!ovnsb_idl_txn) {
                    *sb_changes_pending = true;
                    continue;
                }
                sb_route = sbrec_learned_route_insert(ovnsb_idl_txn);
                sbrec_learned_route_set_datapath(sb_route, datapath);
                if (vrf) {
                    sbrec_learned_route_set_vrf(sb_route, vrf);
                }
                sbrec_learned_route_set_logical_port(sb_route, logical_port);
                sbrec_learned_route_set_ip_prefix(sb_route, ip_prefix);
                sbrec_learned_route_set_nexthop(sb_route, nexthop);

                route_add_entry(&sync_routes, sb_route, false);
            }
        }
        free(ip_prefix);
        free(nexthop);
    }

    struct route_entry *route_e;
    HMAP_FOR_EACH_POP (route_e, hmap_node, &sync_routes) {
        if (route_e->stale) {
            if (ovnsb_idl_txn) {
                sbrec_learned_route_delete(route_e->sb_route);
            } else {
                *sb_changes_pending = true;
            }
        }
        free(route_e);
    }
    hmap_destroy(&sync_routes);
}

/* Last route_exchange netlink operation. */
static int route_exchange_nl_status;

#define CLEAR_ROUTE_EXCHANGE_NL_STATUS() \
    do {                                 \
        route_exchange_nl_status = 0;    \
    } while (0)

#define SET_ROUTE_EXCHANGE_NL_STATUS(error)     \
    do {                                        \
        if (!route_exchange_nl_status) {        \
            route_exchange_nl_status = (error); \
            if (error) {                        \
                poll_immediate_wake();          \
            }                                   \
        }                                       \
    } while (0)

struct advertised_routes_entry {
    struct hmap_node node;

    /* VRFs sharing this Linux routing table, across all datapaths. */
    struct hmapx vrfs;
    uint32_t table_id;
    bool has_unmanaged_vrf;
};

/* Group local VRFs by Linux table ID for route synchronization. */
static void
advertised_routes_add(struct hmap *advertised_routes,
                      const struct advertise_vrf_entry *av)
{
    uint32_t table_id = av->table_id;
    struct advertised_routes_entry *entry = NULL;
    uint32_t hash = maintained_route_table_hash(table_id);
    HMAP_FOR_EACH_WITH_HASH (entry, node, hash, advertised_routes) {
        if (entry->table_id == table_id) {
            break;
        }
    }

    if (entry == NULL) {
        entry = xmalloc(sizeof *entry);
        *entry = (struct advertised_routes_entry) {
            .vrfs = HMAPX_INITIALIZER(&entry->vrfs),
            .table_id = table_id,
        };
        hmap_insert(advertised_routes, &entry->node, hash);
    }

    entry->has_unmanaged_vrf |= av->vrf && !av->maintain_vrf;
    hmapx_add(&entry->vrfs, CONST_CAST(void *, av));
}

/* Synchronize all contributions to a shared Linux table together. */
static void
advertised_routes_tables(const struct hmapx *vrfs,
                         struct vector *route_tables)
{
    struct hmapx_node *vrf_node;
    HMAPX_FOR_EACH (vrf_node, vrfs) {
        const struct advertise_vrf_entry *av = vrf_node->data;
        const struct hmap *routes = &av->routes;

        vector_push(route_tables, &routes);
    }
}

static struct advertised_routes_entry *
advertised_routes_find(const struct hmap *advertised_routes, uint32_t table_id)
{
    struct advertised_routes_entry *arte;
    HMAP_FOR_EACH_WITH_HASH (arte, node,
                             maintained_route_table_hash(table_id),
                             advertised_routes) {
        if (arte->table_id == table_id) {
            return arte;
        }
    }

    return NULL;
}

static void
advertised_routes_build(struct hmap *advertised_routes,
                        const struct hmap *announce_routes)
{
    const struct advertise_datapath_entry *ad;
    HMAP_FOR_EACH (ad, node, announce_routes) {
        const struct advertise_vrf_entry *av;
        HMAP_FOR_EACH (av, node, &ad->vrfs) {
            if (av->active) {
                advertised_routes_add(advertised_routes, av);
            }
        }
    }
}

static void
advertised_routes_destroy(struct hmap *advertised_routes)
{
    struct advertised_routes_entry *arte;
    HMAP_FOR_EACH_POP (arte, node, advertised_routes) {
        hmapx_destroy(&arte->vrfs);
        free(arte);
    }
    hmap_destroy(advertised_routes);
}

/* Turns the routes OVN learns from the table 'rt' into Learned_Route rows of
 * each VRF using that table. */
static void
route_table_resolve_and_sync(
    struct route_table_state *rt, const struct hmapx *vrfs,
    const struct route_exchange_ctx_in *r_ctx_in,
    struct route_exchange_ctx_out *r_ctx_out)
{
    struct vector received_routes =
        VECTOR_EMPTY_INITIALIZER(struct re_nl_received_route_node);

    /* Which nexthop objects matter is decided by the routes we have now. */
    nexthop_ids_clear(&rt->referenced_nhids);

    const struct re_nl_cached_route *cr;
    HMAP_FOR_EACH (cr, node, &rt->learned_routes) {
        re_nl_resolve_route(cr->msg, r_ctx_in->nexthops, &received_routes,
                            &rt->referenced_nhids);
    }

    struct hmapx_node *vrf_node;
    HMAPX_FOR_EACH (vrf_node, vrfs) {
        const struct advertise_vrf_entry *av = vrf_node->data;

        sb_sync_learned_routes(&received_routes, av->datapath->db, av->vrf,
                               &av->bound_ports,
                               r_ctx_in->ovnsb_idl_txn,
                               r_ctx_in->sbrec_port_binding_by_name,
                               r_ctx_in->lr_by_dp_vrf,
                               &r_ctx_out->sb_changes_pending,
                               r_ctx_in->chassis);
    }

    vector_destroy(&received_routes);
}

/* Redoes the Learned_Route rows of every table in 'changed_tables' ('struct
 * route_table_state'). */
static enum route_exchange_handled
resync_changed_tables(const struct hmapx *changed_tables,
                      const struct route_exchange_ctx_in *r_ctx_in,
                      struct route_exchange_ctx_out *r_ctx_out)
{
    if (hmapx_is_empty(changed_tables)) {
        return ROUTE_EXCHANGE_UNCHANGED;
    }

    if (!r_ctx_in->ovnsb_idl_txn) {
        /* Without a transaction we could only record that there are changes
         * left to write, which a full run does better. */
        return ROUTE_EXCHANGE_UNHANDLED;
    }

    struct hmap advertised_routes = HMAP_INITIALIZER(&advertised_routes);
    enum route_exchange_handled handled = ROUTE_EXCHANGE_UPDATED;

    advertised_routes_build(&advertised_routes, r_ctx_in->announce_routes);

    struct hmapx_node *hn;
    HMAPX_FOR_EACH (hn, changed_tables) {
        struct route_table_state *rt = hn->data;
        const struct advertised_routes_entry *arte =
            advertised_routes_find(&advertised_routes, rt->table_id);

        if (!arte) {
            /* The VRFs distributing routes into the table are not the
             * ones it was synced for. */
            handled = ROUTE_EXCHANGE_UNHANDLED;
            break;
        }

        route_table_resolve_and_sync(rt, &arte->vrfs, r_ctx_in,
                                     r_ctx_out);
    }

    advertised_routes_destroy(&advertised_routes);

    return handled;
}

enum route_exchange_handled
route_exchange_handle_route_changes(
    struct route_exchange_state *state,
    const struct route_exchange_ctx_in *r_ctx_in,
    struct route_exchange_ctx_out *r_ctx_out,
    const struct vector *changed_routes)
{
    struct hmapx changed_tables = HMAPX_INITIALIZER(&changed_tables);
    enum route_exchange_handled handled;

    const struct ovn_route_msg *msg;
    VECTOR_FOR_EACH (changed_routes, msg) {
        struct route_table_state *rt =
            route_table_state_find(state, msg->table_id);
        if (!rt) {
            /* A table we have not read, so we do not know the rest of it
             * either. */
            handled = ROUTE_EXCHANGE_UNHANDLED;
            goto out;
        }

        if (re_nl_cached_routes_apply(&rt->learned_routes, msg)) {
            hmapx_add(&changed_tables, rt);
        }
    }

    handled = resync_changed_tables(&changed_tables, r_ctx_in, r_ctx_out);

out:
    hmapx_destroy(&changed_tables);

    return handled;
}

enum route_exchange_handled
route_exchange_handle_nexthop_changes(
    struct route_exchange_state *state,
    const struct route_exchange_ctx_in *r_ctx_in,
    struct route_exchange_ctx_out *r_ctx_out,
    const struct vector *changed_nhids)
{
    struct hmapx changed_tables = HMAPX_INITIALIZER(&changed_tables);

    /* Only a nexthop object one of the routes we learned resolves through can
     * change what we learned.  Anything else, e.g. the FDB nexthops used by
     * EVPN or the ones used by routes in tables we do not sync, leaves the
     * Learned_Route rows as they are. */
    struct route_table_state *rt;
    HMAP_FOR_EACH (rt, node, &state->tables) {
        uint32_t id;
        VECTOR_FOR_EACH (changed_nhids, id) {
            if (nexthop_ids_contains(&rt->referenced_nhids, id)) {
                hmapx_add(&changed_tables, rt);
                break;
            }
        }
    }

    enum route_exchange_handled handled =
        resync_changed_tables(&changed_tables, r_ctx_in, r_ctx_out);
    hmapx_destroy(&changed_tables);

    return handled;
}

/* A name-only VRF can disappear without a Southbound configuration
 * change.  Withdraw local rows for bindings no longer being synced. */
static void
withdraw_inactive_routes(const struct route_exchange_ctx_in *in,
                         struct route_exchange_ctx_out *out,
                         const struct hmapx *active)
{
    struct ovsdb_idl_index *index = in->lr_by_dp_vrf;
    const struct tracked_datapath *td;
    HMAP_FOR_EACH (td, node, in->tracked_datapaths) {
        const struct sbrec_datapath_binding *dp = td->dp;
        for (size_t i = 0; i < dp->n_dynamic_routing_vrfs; i++) {
            struct sbrec_dynamic_routing_vrf *vrf =
                dp->dynamic_routing_vrfs[i];
            if (hmapx_contains(active, vrf)) {
                continue;
            }
            struct sbrec_learned_route *key =
                sbrec_learned_route_index_init_row(index);
            sbrec_learned_route_index_set_datapath(key, dp);
            sbrec_learned_route_index_set_vrf(key, vrf);
            const struct sbrec_learned_route *lr;
            SBREC_LEARNED_ROUTE_FOR_EACH_EQUAL (lr, key, index) {
                const struct sbrec_port_binding *pb = lr->logical_port;
                if (!pb) {
                    continue;
                }
                const struct sbrec_port_binding *cr = lport_get_cr_port(
                    in->sbrec_port_binding_by_name, pb, NULL);
                if (!lport_pb_is_chassis_resident(in->chassis, cr ? cr : pb)) {
                    continue;
                }
                if (in->ovnsb_idl_txn) {
                    sbrec_learned_route_delete(lr);
                } else {
                    out->sb_changes_pending = true;
                }
            }
            sbrec_learned_route_index_destroy_row(key);
        }
    }
}

/* Recreate a managed device when its configured table changes. */
static int
ensure_vrf(const struct advertise_vrf_entry *av, struct simap *previous)
{
    const char *name = av->vrf_name;
    uint32_t current_id = simap_get(&_maintained_vrfs, name);
    if (current_id) {
        return current_id == av->table_id ? 0 : EEXIST;
    }

    uint32_t old_id = simap_get(previous, name);
    if (old_id == av->table_id) {
        return 0;
    }
    if (old_id) {
        int err = re_nl_delete_vrf(name);
        if (err && err != ENODEV) {
            return err;
        }
        simap_find_and_delete(previous, name);
    }

    int err = re_nl_create_vrf(name, av->table_id);
    return err == EEXIST ? 0 : err;
}

static bool
activate_vrf(const struct advertise_vrf_entry *av,
             struct simap *old_maintained_vrfs)
{
    uint32_t table_id = av->table_id;
    if (!TABLE_ID_VALID(table_id)) {
        VLOG_WARN_RL(&rl, "Unable to sync routes for datapath "UUID_FMT": "
                     "invalid table id: %"PRIu32,
                     UUID_ARGS(&av->datapath->db->header_.uuid), table_id);
        return false;
    }

    if (av->maintain_vrf) {
        int error = ensure_vrf(av, old_maintained_vrfs);
        if (error) {
            VLOG_WARN_RL(&rl, "Unable to maintain VRF %s (table %"PRIu32
                         ") for datapath "UUID_FMT": %s.", av->vrf_name,
                         table_id, UUID_ARGS(&av->datapath->db->header_.uuid),
                         ovs_strerror(error));
            /* Keep ownership if deleting the previous device failed. */
            uint32_t old_id = simap_get(old_maintained_vrfs, av->vrf_name);
            if (old_id && !simap_contains(&_maintained_vrfs,
                                         av->vrf_name)) {
                simap_put(&_maintained_vrfs, av->vrf_name, old_id);
            }
            /* Configuration conflicts must not cause a busy retry. */
            if (error != EEXIST && error != EINVAL) {
                SET_ROUTE_EXCHANGE_NL_STATUS(error);
            }
            return false;
        }
        simap_put(&_maintained_vrfs, av->vrf_name, table_id);
    } else if (!av->vrf) {
        /* Relinquish ownership without removing the device.  Another
         * router may still request management of the same VRF. */
        simap_find_and_delete(old_maintained_vrfs, av->vrf_name);
    }
    return true;
}

void
route_exchange_run(struct route_exchange_state *state,
                   const struct route_exchange_ctx_in *r_ctx_in,
                   struct route_exchange_ctx_out *r_ctx_out)
{
    struct hmap advertised_routes = HMAP_INITIALIZER(&advertised_routes);
    struct simap old_maintained_vrfs = SIMAP_INITIALIZER(&old_maintained_vrfs);
    simap_swap(&_maintained_vrfs, &old_maintained_vrfs);
    struct hmap old_maintained_route_table =
        HMAP_INITIALIZER(&old_maintained_route_table);
    hmap_swap(&_maintained_route_tables, &old_maintained_route_table);
    int error;

    CLEAR_ROUTE_EXCHANGE_NL_STATUS();
    struct hmapx active = HMAPX_INITIALIZER(&active);
    const struct advertise_datapath_entry *ad;
    HMAP_FOR_EACH (ad, node, r_ctx_in->announce_routes) {
        struct advertise_vrf_entry *av;
        HMAP_FOR_EACH (av, node, &ad->vrfs) {
            av->active = activate_vrf(av, &old_maintained_vrfs);
            if (!av->active) {
                continue;
            }
            advertised_routes_add(&advertised_routes, av);
            if (av->vrf) {
                hmapx_add(&active, CONST_CAST(void *, av->vrf));
            }
        }
    }
    withdraw_inactive_routes(r_ctx_in, r_ctx_out, &active);
    hmapx_destroy(&active);

    struct advertised_routes_entry *arte;
    HMAP_FOR_EACH (arte, node, &advertised_routes) {
        maintained_route_table_add(arte->table_id);

        struct route_table_state *rt = route_table_state_get(state,
                                                             arte->table_id);
        struct vector route_tables =
            VECTOR_EMPTY_INITIALIZER(const struct hmap *);
        advertised_routes_tables(&arte->vrfs, &route_tables);

        error = re_nl_sync_routes(arte->table_id, &route_tables,
                                  &rt->learned_routes);
        SET_ROUTE_EXCHANGE_NL_STATUS(error);
        vector_destroy(&route_tables);

        route_table_resolve_and_sync(rt, &arte->vrfs, r_ctx_in,
                                     r_ctx_out);
        vector_push(r_ctx_out->route_table_watches, &arte->table_id);
    }

    /* Forget the tables we do not sync anymore. */
    struct route_table_state *rt;
    HMAP_FOR_EACH_SAFE (rt, node, &state->tables) {
        if (!advertised_routes_find(&advertised_routes, rt->table_id)) {
            route_table_state_destroy(state, rt);
        }
    }

    /* Remove routes in tables previously maintained by us. */
    struct maintained_route_table_entry *mrt;
    HMAP_FOR_EACH_POP (mrt, node, &old_maintained_route_table) {
        if (!maintained_route_table_contains(mrt->table_id)) {
            error = re_nl_cleanup_routes(mrt->table_id);
            if (error) {
                /* If netlink transaction fails, we will retry next time. */
                maintained_route_table_add(mrt->table_id);
                SET_ROUTE_EXCHANGE_NL_STATUS(error);
            }
        }
        free(mrt);
    }
    hmap_destroy(&old_maintained_route_table);

    /* Remove VRFs previously maintained by us not found in the above loop. */
    struct simap_node *vrf;
    SIMAP_FOR_EACH (vrf, &old_maintained_vrfs) {
        const struct advertised_routes_entry *entry =
            advertised_routes_find(&advertised_routes, vrf->data);
        /* An explicit unmanaged VRF relinquishes ownership by table ID. */
        if (entry && entry->has_unmanaged_vrf) {
            continue;
        }
        if (!simap_contains(&_maintained_vrfs, vrf->name)) {
            error = re_nl_delete_vrf(vrf->name);
            if (error && error != ENODEV) {
                simap_put(&_maintained_vrfs, vrf->name, vrf->data);
                SET_ROUTE_EXCHANGE_NL_STATUS(error);
            }
        }
    }
    simap_destroy(&old_maintained_vrfs);
    advertised_routes_destroy(&advertised_routes);
}

void
route_exchange_cleanup_vrfs(void)
{
    struct maintained_route_table_entry *mrt;
    HMAP_FOR_EACH (mrt, node, &_maintained_route_tables) {
        re_nl_cleanup_routes(mrt->table_id);
    }

    struct simap_node *vrf;
    SIMAP_FOR_EACH (vrf, &_maintained_vrfs) {
        re_nl_delete_vrf(vrf->name);
    }
}

void
route_exchange_destroy(void)
{
    struct maintained_route_table_entry *mrt;
    HMAP_FOR_EACH_POP (mrt, node, &_maintained_route_tables) {
        free(mrt);
    }

    simap_destroy(&_maintained_vrfs);
    hmap_destroy(&_maintained_route_tables);
}

int
route_exchange_status_run(void)
{
    return route_exchange_nl_status;
}
