/*
 * Copyright (c) 2026, Red Hat, Inc.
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

#ifndef LOGICAL_FLOW_TAGS_H
#define LOGICAL_FLOW_TAGS_H 1

#include <inttypes.h>
#include <stdbool.h>

struct ds;
struct sbrec_logical_flow;
struct smap;

/* Tags stored into SB.Logical_Flow.tags:<tag> by northd when flows
 * are synced. */
#define MATCH_INPORT_FMT  "__inport == %"PRIu32
#define MATCH_OUTPORT_FMT "__outport == %"PRIu32
#define SET_INPORT_FMT    "__inport = %"PRIu32
#define SET_OUTPORT_FMT   "__outport = %"PRIu32

/* Use these helpers when building logical flows with numeric __inport or
 * __outport matches or assignments.  Declare a local tag with the appropriate
 * DECLARE_*_TAG() macro, then format the operand with the matching
 * MATCH_*_FMT and MATCH_*_ARG() or SET_*_FMT and SET_*_ARG() pair.  Pass the
 * tag to ovn_lflow_add() with the corresponding WITH_TAG_*() macro.
 *
 * Use match tags for required comparisons only.  Use distinct tags for
 * multiple port operands in one formatter call.
 *
 * The argument macros receive 'struct ovn_port' pointer variables as
 * argument and supply the port tunnel key to the formatter.  This lets
 * -Wunused-but-set-variable catch a missing flow tag when the formatter's
 * argument sets the tag variable and nothing reads it.
 */
#define __PORT_TAG(OP, TYPE) __##OP##_##TYPE##_tag__
#define __DECLARE_TAG(OP, TYPE) uint32_t __PORT_TAG(OP, TYPE)
#define __ACCESS_TAG(OP, TYPE) __PORT_TAG(OP, TYPE)
#define __PORT_ARG(OP, TYPE) \
    (__PORT_TAG(OP, TYPE) = (OP)->tunnel_key, (OP)->tunnel_key)

#define DECLARE_INPORT_TAG(OP)      __DECLARE_TAG(OP, match_inport)
#define DECLARE_OUTPORT_TAG(OP)     __DECLARE_TAG(OP, match_outport)
#define DECLARE_SET_INPORT_TAG(OP)  __DECLARE_TAG(OP, set_inport)
#define DECLARE_SET_OUTPORT_TAG(OP) __DECLARE_TAG(OP, set_outport)

#define ACCESS_INPORT_TAG(OP)      __ACCESS_TAG(OP, match_inport)
#define ACCESS_OUTPORT_TAG(OP)     __ACCESS_TAG(OP, match_outport)
#define ACCESS_SET_INPORT_TAG(OP)  __ACCESS_TAG(OP, set_inport)
#define ACCESS_SET_OUTPORT_TAG(OP) __ACCESS_TAG(OP, set_outport)

#define MATCH_INPORT_ARG(OP)  __PORT_ARG(OP, match_inport)
#define MATCH_OUTPORT_ARG(OP) __PORT_ARG(OP, match_outport)
#define SET_INPORT_ARG(OP)    __PORT_ARG(OP, set_inport)
#define SET_OUTPORT_ARG(OP)   __PORT_ARG(OP, set_outport)

#define WITH_TAG_INPORT_KEY(OP) \
    .tags.keys[LFLOW_TAG_INPORT_KEY] = __PORT_TAG(OP, match_inport)
#define WITH_TAG_OUTPORT_KEY(OP) \
    .tags.keys[LFLOW_TAG_OUTPORT_KEY] = __PORT_TAG(OP, match_outport)
#define WITH_TAG_INPORT_SET_KEY(OP) \
    .tags.keys[LFLOW_TAG_INPORT_SET_KEY] = __PORT_TAG(OP, set_inport)
#define WITH_TAG_OUTPORT_SET_KEY(OP) \
    .tags.keys[LFLOW_TAG_OUTPORT_SET_KEY] = __PORT_TAG(OP, set_outport)

enum ovn_lflow_tag_type {
    LFLOW_TAG_INPORT_KEY,
    LFLOW_TAG_OUTPORT_KEY,
    LFLOW_TAG_INPORT_SET_KEY,
    LFLOW_TAG_OUTPORT_SET_KEY,
    LFLOW_TAG_MAX,
};

struct ovn_lflow_tags {
    char *io_port;
    uint32_t keys[LFLOW_TAG_MAX];
};

struct ovn_lflow_tags ovn_lflow_tags_init(const struct smap *tags);
struct ovn_lflow_tags ovn_lflow_tags_init_keys(const struct smap *tags);
struct ovn_lflow_tags ovn_lflow_tags_clone(const struct ovn_lflow_tags *);
bool ovn_lflow_tags_equal(const struct ovn_lflow_tags *,
                          const struct ovn_lflow_tags *);
uint32_t ovn_lflow_tags_key_get(const struct ovn_lflow_tags *,
                                enum ovn_lflow_tag_type);
void ovn_lflow_tags_store(const struct ovn_lflow_tags *tags, struct smap *m);
void ovn_lflow_tags_sync(const struct ovn_lflow_tags *,
                         const struct sbrec_logical_flow *);
/* One tagged operand in the original match or action string. */
struct ovn_lflow_port_key_span {
    const char *start;  /* Start of the numeric port field name. */
    uint32_t key;       /* Datapath-relative port key. */
    uint8_t prefix_len; /* Bytes before the key literal. */
    uint8_t len;        /* Bytes in the entire operand. */
};

/* Used for expanding raw port key matches/actions into human readable
 * port names. */
struct ovn_lflow_port_key_spans {
    struct ovn_lflow_port_key_span spans[2]; /* Ordered by text position. */
};

struct ovn_lflow_port_key_spans ovn_lflow_tags_find_port_key_spans(
    const char *text, bool is_text_action, const struct ovn_lflow_tags *);
void ovn_lflow_tags_put_port_key_spans(
    struct ds *, const char *text, const struct ovn_lflow_port_key_spans *,
    const char *(*lookup_port_by_key)(const void *arg, uint32_t key),
    const void *lookup_arg);
bool ovn_lflow_tags_validate(const struct ovn_lflow_tags *,
                             const char *match,
                             const char *actions);
void ovn_lflow_tags_destroy(struct ovn_lflow_tags *);

#endif /* LOGICAL_FLOW_TAGS_H */
