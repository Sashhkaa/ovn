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

#include <config.h>

#include "logical-flow-tags.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "openvswitch/dynamic-string.h"
#include "openvswitch/json.h"
#include "smap.h"
#include "util.h"

#include "ovn-sb-idl.h"

static const char *ovn_lflow_tag_names[LFLOW_TAG_MAX] = {
    [LFLOW_TAG_INPORT_KEY] = "inport_key",
    [LFLOW_TAG_OUTPORT_KEY] = "outport_key",
    [LFLOW_TAG_INPORT_SET_KEY] = "inport_set_key",
    [LFLOW_TAG_OUTPORT_SET_KEY] = "outport_set_key",
};

/* Read the numeric keys without copying the named port tag. */
struct ovn_lflow_tags
ovn_lflow_tags_init_keys(const struct smap *tags)
{
    struct ovn_lflow_tags lflow_tags = {0};

    for (size_t i = 0; i < LFLOW_TAG_MAX; i++) {
        lflow_tags.keys[i] = smap_get_uint(tags, ovn_lflow_tag_names[i], 0);
    }

    return lflow_tags;
}

struct ovn_lflow_tags
ovn_lflow_tags_init(const struct smap *tags)
{
    struct ovn_lflow_tags lflow_tags = ovn_lflow_tags_init_keys(tags);
    lflow_tags.io_port = nullable_xstrdup(smap_get(tags, "in_out_port"));
    return lflow_tags;
}

struct ovn_lflow_tags
ovn_lflow_tags_clone(const struct ovn_lflow_tags *tags)
{
    struct ovn_lflow_tags result = (struct ovn_lflow_tags) {
        .io_port = nullable_xstrdup(tags->io_port),
    };

    memcpy(&result.keys, tags->keys, sizeof result.keys);
    return result;
}

bool
ovn_lflow_tags_equal(const struct ovn_lflow_tags *t1,
                     const struct ovn_lflow_tags *t2)
{
    return nullable_string_is_equal(t1->io_port, t2->io_port) &&
        !memcmp(t1->keys, t2->keys, sizeof t1->keys);
}

uint32_t
ovn_lflow_tags_key_get(const struct ovn_lflow_tags *tags,
                       enum ovn_lflow_tag_type t)
{
    ovs_assert(t < LFLOW_TAG_MAX);
    return tags->keys[t];
}

void
ovn_lflow_tags_store(const struct ovn_lflow_tags *tags, struct smap *m)
{
    if (tags->io_port) {
        smap_add(m, "in_out_port", tags->io_port);
    }

    for (size_t i = 0; i < LFLOW_TAG_MAX; i++) {
        uint32_t key = ovn_lflow_tags_key_get(tags, i);
        if (key) {
            smap_add_format(m, ovn_lflow_tag_names[i], "%"PRIu32, key);
        }
    }
}

void
ovn_lflow_tags_sync(const struct ovn_lflow_tags *tags,
                    const struct sbrec_logical_flow *sbflow)
{
    if (!nullable_string_is_equal(smap_get(&sbflow->tags, "in_out_port"),
                                 tags->io_port)) {
        if (tags->io_port) {
            sbrec_logical_flow_update_tags_setkey(sbflow, "in_out_port",
                                                  tags->io_port);
        } else {
            sbrec_logical_flow_update_tags_delkey(sbflow, "in_out_port");
        }
    }

    for (size_t i = 0; i < LFLOW_TAG_MAX; i++) {
        const char *key_name = ovn_lflow_tag_names[i];
        uint32_t old_key =
            smap_get_uint(&sbflow->tags, key_name, 0);
        if (old_key != tags->keys[i]) {
            if (tags->keys[i]) {
                char value[16];
                snprintf(value, sizeof value, "%"PRIu32, tags->keys[i]);
                sbrec_logical_flow_update_tags_setkey(sbflow, key_name,
                                                      value);
            } else {
                sbrec_logical_flow_update_tags_delkey(sbflow, key_name);
            }
        }
    }
}

struct ovn_lflow_port_key_spans
ovn_lflow_tags_find_port_key_spans(const char *text, bool is_text_action,
                                   const struct ovn_lflow_tags *tags)
{
    const char *const fields[] = {"__inport", "__outport"};
    const uint32_t keys[] = {
        ovn_lflow_tags_key_get(tags, is_text_action
                                     ? LFLOW_TAG_INPORT_SET_KEY
                                     : LFLOW_TAG_INPORT_KEY),
        ovn_lflow_tags_key_get(tags, is_text_action
                                     ? LFLOW_TAG_OUTPORT_SET_KEY
                                     : LFLOW_TAG_OUTPORT_KEY),
    };
    const char *op = is_text_action ? " = " : " == ";
    struct ovn_lflow_port_key_spans result = {0};
    size_t n = 0;

    for (size_t i = 0; i < ARRAY_SIZE(fields); i++) {
        if (!keys[i]) {
            continue;
        }

        char needle[32];
        size_t len = snprintf(needle, sizeof needle, "%s%s%"PRIu32,
                              fields[i], op, keys[i]);
        const char *start = strstr(text, needle);
        if (start) {
            result.spans[n++] = (struct ovn_lflow_port_key_span) {
                .start = start,
                .key = keys[i],
                .prefix_len = strlen(fields[i]) + strlen(op),
                .len = len,
            };
        }
    }

    if (n == 2 && result.spans[1].start < result.spans[0].start) {
        struct ovn_lflow_port_key_span first = result.spans[0];
        result.spans[0] = result.spans[1];
        result.spans[1] = first;
    }
    return result;
}

/* Rewrite the tagged operands whose keys resolve in the current datapath. */
void
ovn_lflow_tags_put_port_key_spans(
    struct ds *out, const char *text,
    const struct ovn_lflow_port_key_spans *spans,
    const char *(*lookup_port_by_key)(const void *arg, uint32_t key),
    const void *lookup_arg)
{
    for (size_t i = 0; i < ARRAY_SIZE(spans->spans); i++) {
        const struct ovn_lflow_port_key_span *span = &spans->spans[i];
        if (!span->start) {
            break;
        }

        const char *name = lookup_port_by_key(lookup_arg, span->key);
        if (name) {
            ds_put_buffer(out, text, span->start - text);
            ds_put_buffer(out, span->start + 2, span->prefix_len - 2);
            json_string_escape(name, out);
            text = span->start + span->len;
        }
    }
    ds_put_cstr(out, text);
}

static bool
ovn_lflow_tags_validate_key(const char *text OVS_UNUSED,
                            const char *field OVS_UNUSED,
                            uint32_t key OVS_UNUSED)
{
#ifdef OVN_LFLOW_VALIDATE_TAGS
    const char *first = strstr(text, field);
    if (key) {
        return first && !strstr(first + strlen(field), field);
    } else {
        return !first;
    }
#else
    return true;
#endif
}

bool
ovn_lflow_tags_validate(const struct ovn_lflow_tags *tags,
                        const char *match, const char *actions)
{
    uint32_t inport_key = ovn_lflow_tags_key_get(tags, LFLOW_TAG_INPORT_KEY);
    uint32_t outport_key = ovn_lflow_tags_key_get(tags, LFLOW_TAG_OUTPORT_KEY);

    if (tags->io_port && (inport_key || outport_key)) {
        return false;
    }

    uint32_t inport_set_key =
        ovn_lflow_tags_key_get(tags, LFLOW_TAG_INPORT_SET_KEY);
    uint32_t outport_set_key =
        ovn_lflow_tags_key_get(tags, LFLOW_TAG_OUTPORT_SET_KEY);

    return ovn_lflow_tags_validate_key(match, "__inport", inport_key) &&
        ovn_lflow_tags_validate_key(match, "__outport", outport_key) &&
        ovn_lflow_tags_validate_key(actions, "__inport", inport_set_key) &&
        ovn_lflow_tags_validate_key(actions, "__outport", outport_set_key);
}

void
ovn_lflow_tags_destroy(struct ovn_lflow_tags *lflow_tags)
{
    if (!lflow_tags) {
        return;
    }
    free(lflow_tags->io_port);
}
