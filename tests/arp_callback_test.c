/* Exercise the real callback while replacing only the L1 and FCMP outputs. */
#define main fishnode_program_main
#include "../src/fishnode.c"
#undef main

static int fcmp_calls, send_calls, received_len;
static uint32_t received_code;
static unsigned char received_frame[sizeof(struct fishheader)];

static void record_fcmp(void *frame, int len, uint32_t code)
{
   ++fcmp_calls;
   received_len = len;
   received_code = code;
   memcpy(received_frame, frame, sizeof(received_frame));
}

int __wrap_fish_l1_send(void *frame)
{
   struct l2header *header = frame;
   ++send_calls;
   assert(in_cksum(frame, ntohs(header->length)) == 0);
   return 0;
}

static struct l2header *make_frame(uint8_t protocol, size_t payload_len)
{
   struct l2header *header = calloc(1, sizeof(*header) + payload_len);
   assert(header != NULL);
   header->proto = protocol;
   header->length = htons(sizeof(*header) + payload_len);
   memset((uint8_t *)header + sizeof(*header), 0x42, payload_len);
   return header;
}

int main(void)
{
   fn_l2addr_t invalid = {{0}};
   fn_l2addr_t valid = {{1, 2, 3, 4, 5, 6}};
   fish_fcmp.send_fcmp_response = record_fcmp;

   my_arp_cb(invalid, make_frame(FISHNET, sizeof(struct fishheader)));
   assert(fcmp_calls == 1 && send_calls == 0);
   assert(received_len == sizeof(struct fishheader) && received_code == 3);
   for (size_t i = 0; i < sizeof(received_frame); ++i)
      assert(received_frame[i] == 0x42);

   my_arp_cb(invalid, make_frame(NEIGHBOR, sizeof(struct fishheader)));
   my_arp_cb(invalid, make_frame(FISHNET, sizeof(struct fishheader) - 1));
   assert(fcmp_calls == 1 && send_calls == 0);

   my_arp_cb(valid, make_frame(FISHNET, sizeof(struct fishheader)));
   assert(fcmp_calls == 1 && send_calls == 1);
   assert(report_space() == 0);
   puts("ARP callback tests passed");
   return 0;
}
