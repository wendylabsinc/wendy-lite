#include "wendy_com_msg.pb.h"

/* nanopb clears a static submessage on a oneof switch. A direct callback
 * does not get that treatment. Never interpret the previous reply's data
 * as a function pointer. As for upload chunks, the first decode identifies
 * the member and a second decode can explicitly install a callback. */
bool wcom_response_field(pb_istream_t *input, pb_ostream_t *output, const pb_field_t *field)
{
    if (input && field->tag == WendyComResponse_mesh_topology_tag) {
        WendyComResponse *reply = field->message;
        if (reply->which_data != field->tag) {
            reply->which_data = field->tag;
            reply->data.mesh_topology = (pb_callback_t){0};
        }
    }
    return pb_default_field_callback(input, output, field);
}
