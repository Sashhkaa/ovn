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

bool
ovn_lflow_tags_validate(const struct ovn_lflow_tags *tags)
{
    uint32_t inport_key = ovn_lflow_tags_key_get(tags, LFLOW_TAG_INPORT_KEY);
    uint32_t outport_key = ovn_lflow_tags_key_get(tags, LFLOW_TAG_OUTPORT_KEY);

    return !tags->io_port || (!inport_key && !outport_key);
}

void
ovn_lflow_tags_destroy(struct ovn_lflow_tags *lflow_tags)
{
    if (!lflow_tags) {
        return;
    }
    free(lflow_tags->io_port);
}
