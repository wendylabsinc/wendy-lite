/* Compact direct-link reports, driven without the rest of the mesh runtime. */
#include "mesh_topology.h"
#include "pb_decode.h"
#include "topology.pb.h"
#include <stdlib.h>
#include <string.h>
#include <assert.h>

static int64_t now;
int64_t esp_timer_get_time(void) { return now; }

struct sample {
    struct wn_direct_link links[9];
    unsigned count;
};
static void collect(struct wn_direct_watch *w, void *context)
{
    const struct sample *s = context;
    for (unsigned i = 0; i < s->count; ++i)
        wn_direct_add(w, &s->links[i]);
}
static void expect(struct wn_direct_watch *w, struct sample *s, const uint8_t *body, size_t n)
{
    const uint8_t *data = NULL;
    size_t size = 0;
    now += 250000;
    wn_direct_sample(s, collect);
    assert(wn_direct_poll(w, &data, &size) == (n > 0));
    assert(size == n);
    if (!n)
        return;
    assert(!memcmp(data, body, n));
    pb_istream_t in = pb_istream_from_buffer(data, size);
    wendy_mesh_topology_v1_TopologyFrame f = wendy_mesh_topology_v1_TopologyFrame_init_zero;
    assert(pb_decode(&in, wendy_mesh_topology_v1_TopologyFrame_fields, &f));
}

int main(void)
{
    struct wn_direct_watch *w = wn_direct_open();
    struct sample s = {0};
    const uint8_t empty[] = {0x38, 1, 0x42, 1, 0};
    expect(w, &s, empty, sizeof empty);
    wn_direct_close(w);

    w = wn_direct_open();
    s.links[0] = (struct wn_direct_link){.id = 99, .cost = 128, .carrier = 1, .uuid = {7}};
    s.links[1] = (struct wn_direct_link){.id = 100, .cost = 4096, .carrier = 2, .uuid = {7}};
    s.count = 2;
    const uint8_t initial[] = {0x5a,18,0x0a,16,7,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
                               0x38,1,0x42,5,16,1,17,1,98};
    expect(w, &s, initial, sizeof initial);
    wn_direct_close(w);

    w = wn_direct_open();
    s.links[1].uuid[0] = 9;
    s.links[1].operator_suffix = "a";
    const uint8_t mixed[] = {0x5a,41,0x0a,16,7,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
                             0x12,21,0x0a,1,'a',0x12,16,9,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
                             0x38,1,0x42,5,16,1,17,2,98};
    expect(w, &s, mixed, sizeof mixed);
    wn_direct_close(w);

    w = wn_direct_open();
    now += 5000001;
    const uint8_t *data;
    size_t size;
    assert(wn_direct_poll(w, &data, &size) == -1);
    wn_direct_close(w);
    return 0;
}
