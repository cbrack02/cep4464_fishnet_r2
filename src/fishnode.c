#include "fishnode.h"
#include "fish.h"
#include <assert.h>
#include <signal.h>
#include <string.h>
#include <time.h>
#include <stdint.h>
#include <stdbool.h>
#include "smartalloc.h"
#define DEBUG
static int noprompt = 0;

void sigint_handler(int sig)
{
   if (SIGINT == sig)
	   fish_main_exit();
}

static int print_route(void *callback_data __attribute__((unused)),
      fnaddr_t dest, int prefix_len __attribute((unused)),
      fnaddr_t net_hop __attribute((unused)),
      int metric __attribute((unused)),
      void *entry_data __attribute__((unused))) {
   printf("%s\n", fn_ntoa(dest));
   return 0;
}

static void keyboard_callback(char *line)
{
   if (0 == strcasecmp("show neighbors", line))
      fish_print_neighbor_table();
   else if (0 == strcasecmp("show arp", line))
      fish_print_arp_table();
   else if (0 == strcasecmp("show route", line)) {
      fish_print_forwarding_table();
      fish_fwd.iterate_entries(&print_route, NULL, FISH_FWD_TYPE_BROADCAST);
   }
   else if (0 == strcasecmp("show dv", line))
      fish_print_dv_state();
   else if (0 == strcasecmp("quit", line) || 0 == strcasecmp("exit", line))
      fish_main_exit();
   else if (0 == strcasecmp("show topo", line))
      fish_print_lsa_topo();
   else if (0 == strcasecmp("help", line) || 0 == strcasecmp("?", line)) {
      printf("Available commands are:\n"
             "    exit                         Quit the fishnode\n"
             "    help                         Display this message\n"
             "    quit                         Quit the fishnode\n"
             "    show arp                     Display the ARP table\n"
             "    show dv                      Display the dv routing state\n"
             "    show neighbors               Display the neighbor table\n"
             "    show route                   Display the forwarding table\n"
             "    show topo                    Display the link-state routing\n"
             "                                 algorithm's view of the network\n"
             "                                 topology\n"
             "    ?                            Display this message\n"
            );
   }
   else if (line[0] != 0)
      printf("Type 'help' or '?' for a list of available commands.  "
             "Unknown command: %s\n", line);

   if (!noprompt)
      printf("> ");

   fflush(stdout);
}

// Prototypes for program 2.  Taken directly from fish.h header file
#ifdef L2_IMPL
arp_entry_t *arp_cache = NULL;
int my_fish_l2_send(void *l3frame, fnaddr_t next_hop, int len, uint8_t l2_proto)
{
   if (len < 0 || len > MTU - (int)sizeof(struct l2header))
      return -1;
   void* l2frame = malloc(MTU);
   if (l2frame == NULL)
      return -1;
   struct l2header* l2head = l2frame;
   l2head -> src = fish_getl2address();
   l2head -> proto = l2_proto;
   l2head -> length = htons(len + sizeof(struct l2header));
   void* l3frame_cpy = (uint8_t*)l2frame + sizeof(struct l2header);
   memcpy(l3frame_cpy,l3frame,len);
   memset(&l2head -> checksum, 0, 2);
   fish_arp.resolve_fnaddr(next_hop,&my_arp_cb,l2head);
   return 0;
}

void my_arp_cb(fn_l2addr_t l2addr, void* frame)
{
   struct l2header* l2head = frame;
   if (FNL2_VALID(l2addr)) {
      l2head -> dest = l2addr;
      l2head -> checksum = in_cksum(l2head,ntohs(l2head -> length));
      fish_l1_send(frame);
   } else if (l2head->proto == FISHNET &&
              ntohs(l2head->length) >= sizeof(*l2head) + sizeof(struct fishheader)) {
      void *l3frame = (uint8_t *)frame + sizeof(*l2head);
      int l3len = ntohs(l2head->length) - sizeof(*l2head);
      fish_fcmp.send_fcmp_response(l3frame, l3len, 3); /* Host Unreachable */
   }
   free(l2head);
}

int my_fishnode_l2_receive(void *l2frame)
{
   struct l2header* l2head = l2frame;
   uint16_t checksum_calc = in_cksum(l2frame,ntohs(l2head -> length));
   fn_l2addr_t my_addr = fish_getl2address();
   if (checksum_calc != 0) {
      //invalid checksum, drop packet.
      return 0;
   }
   if (!FNL2_EQ(l2head -> dest,my_addr) && !(FNL2_EQ(l2head -> dest,ALL_L2_NEIGHBORS))) {
      //data is not for me, drop packet.
      return 0;
   }
   void* l3frame = (uint8_t*)l2frame + sizeof(struct l2header);
   switch(l2head -> proto){
      case FISHNET:
         break;
      case ARP:
         (*fish_arp.arp_received)(l2frame);
         break;
      case NEIGHBOR:
         break;
      case DVR:
         break;
      default:
   }
   (*fish_l3.fish_l3_receive)(l3frame,ntohs(l2head -> length) - sizeof(struct l2header),l2head -> proto);
   return 0;
}

void my_arp_received(void *l2frame)
{
   struct l2header* l2head = l2frame;
   struct arpheader* arphead = (struct arpheader*)((uint8_t*) l2frame + sizeof(struct l2header));
   switch(ntohl(arphead -> type)) {
      case REQUEST:
         if (arphead -> queried_l3 == fish_getaddress())
            my_send_arp_response(l2head -> src, arphead -> queried_l3);
         break;
      case RESPONSE:
         (*fish_arp.add_arp_entry)(arphead -> l2, arphead -> queried_l3,EXPIRE_TIME);
         break;
      default:
   }

}

void my_send_arp_request(fnaddr_t l3addr)
{
   void* l2frame = malloc(sizeof(struct l2header) + sizeof(struct arpheader));
   struct l2header* l2head = l2frame;
   l2head -> dest = ALL_L2_NEIGHBORS;
   l2head -> src = fish_getl2address();
   l2head -> proto = ARP;
   l2head -> checksum = 0;
   l2head -> length = htons(0x1f);
   struct arpheader* arphead = (struct arpheader*)((uint8_t*) l2frame + sizeof(struct l2header));
   arphead -> queried_l3 = l3addr;
   arphead -> type = htonl(REQUEST);
   memset(&arphead -> l2,0,6);
   l2head -> checksum = in_cksum(l2head,sizeof(struct l2header) + sizeof(struct arpheader));
   fish_l1_send(l2frame);
   free(l2frame);
}

void my_send_arp_response(fn_l2addr_t l2addr, fnaddr_t l3addr)
{
   void* l2frame = malloc(sizeof(struct l2header) + sizeof(struct arpheader));
   struct l2header* l2head = l2frame;
   l2head -> dest = l2addr;
   l2head -> src = fish_getl2address();
   l2head -> proto = ARP;
   l2head -> checksum = 0;
   l2head -> length = htons(sizeof(struct l2header) + sizeof(struct arpheader));
   struct arpheader* arphead = (struct arpheader*)((uint8_t*) l2frame + sizeof(struct l2header));
   arphead -> queried_l3 = l3addr;
   arphead -> type = htonl(RESPONSE);
   arphead -> l2 = fish_getl2address();
   l2head -> checksum = in_cksum(l2head,sizeof(struct l2header) + sizeof(struct arpheader));
   fish_l1_send(l2frame);
   free(l2frame);
}

static void complete_arp_callbacks(struct arp_entry *entry, fn_l2addr_t addr)
{
   struct arp_cb *pending = entry->cb;
   entry->cb = NULL;
   while (pending != NULL) {
      struct arp_cb *next = pending->next;
      pending->cb(addr, pending->packet);
      free(pending);
      pending = next;
   }
}

struct arp_entry* find_arp_entry(fnaddr_t addr)
{
   struct arp_entry *curr = arp_cache;
   while (curr != NULL && curr->l3 != addr)
      curr = curr->next;
   return curr;
}

void arp_invalidate_entry(void *param)
{
   struct arp_entry *entry = param;
   struct arp_entry **link = &arp_cache;
   while (*link != NULL && *link != entry)
      link = &(*link)->next;
   if (*link == NULL)
      return;
   *link = entry->next;
   if (entry->monitor)
      fish_cancelevent(entry->monitor);
   free(entry);
}

void my_add_arp_entry(fn_l2addr_t l2addr, fnaddr_t addr, int timeout)
{
   struct arp_entry *entry = find_arp_entry(addr);
   if (entry == NULL) {
      entry = calloc(1, sizeof(*entry));
      if (entry == NULL)
         return;
      entry->l3 = addr;
      entry->next = arp_cache;
      arp_cache = entry;
   }
   if (entry->monitor)
      fish_cancelevent(entry->monitor);
   entry->monitor = 0;
   entry->l2 = l2addr;
   entry->state = RESOLVED;
   entry->expire = time(NULL) + timeout;
   complete_arp_callbacks(entry, l2addr);
}

static void arp_retry(void *param)
{
   struct arp_entry *entry = param;
   entry->monitor = 0;
   if (entry->retries >= 4) {
      fn_l2addr_t invalid = {0};
      struct arp_cb *pending = entry->cb;
      entry->cb = NULL;
      arp_invalidate_entry(entry);
      while (pending != NULL) {
         struct arp_cb *next = pending->next;
         pending->cb(invalid, pending->packet);
         free(pending);
         pending = next;
      }
      return;
   }
   entry->retries++;
   fish_arp.send_arp_request(entry->l3);
   entry->monitor = fish_scheduleevent(2500, arp_retry, entry);
}

void my_resolve_fnaddr(fnaddr_t addr, arp_resolution_cb cb, void *param)
{
   if (addr == ALL_NEIGHBORS) {
      cb(ALL_L2_NEIGHBORS, param);
      return;
   }
   struct arp_entry *entry = find_arp_entry(addr);
   if (entry != NULL && entry->state == RESOLVED && entry->expire > time(NULL)) {
      cb(entry->l2, param);
      return;
   }
   if (entry == NULL) {
      entry = calloc(1, sizeof(*entry));
      if (entry == NULL) {
         fn_l2addr_t invalid = {0};
         cb(invalid, param);
         return;
      }
      entry->l3 = addr;
      entry->next = arp_cache;
      arp_cache = entry;
   }
   struct arp_cb *pending = malloc(sizeof(*pending));
   if (pending == NULL) {
      fn_l2addr_t invalid = {0};
      cb(invalid, param);
      return;
   }
   pending->cb = cb;
   pending->packet = param;
   pending->next = entry->cb;
   entry->cb = pending;
   if (entry->state != INCOMPLETE) {
      entry->state = INCOMPLETE;
      entry->retries = 0;
      arp_retry(entry);
   }
}

#endif

#ifdef L3_IMPL
struct seen_packet *broadcast_list = NULL;
struct fw_table_entry *fw_table = NULL;

int search_broadcast_pkt_list(fnaddr_t source, uint32_t pkt_id) {
   struct seen_packet *curr = broadcast_list;
   while (curr != NULL) {
      if (curr->source == source &&
          curr->packet_id == pkt_id) {
         /* Already seen. */
         break;
          }

      curr = curr->next;
   }

   if (curr != NULL) {
      return 1;
   } else {
      struct seen_packet *entry = malloc(sizeof(struct seen_packet));
      entry->source = source;
      entry->packet_id = pkt_id;
      entry->next = broadcast_list;
      broadcast_list = entry;
      return 0;
   }
}
int my_fishnode_l3_receive(void *l3frame, int len, uint8_t protocol)
{
   if (len < 0 || (size_t)len < sizeof(struct fishheader)) {
      return 0;
   }
   struct fishheader *l3header = (struct fishheader*)l3frame;
   void* l4frame = (uint8_t*)l3frame + sizeof(struct fishheader);
   if (l3header -> dest == fish_getaddress()) {
      fish_l4.fish_l4_receive(l4frame, len - sizeof(struct fishheader),l3header -> proto, l3header -> src);
   }
   else {
      //non-local traffic, forward it!
      void* l3copy = malloc(len);
      memcpy(l3copy,l3frame,len);
      struct fishheader *l3header_copy = l3copy;
      if (l3header_copy -> ttl != 0) {
         l3header_copy -> ttl = l3header -> ttl - 1;
      }
      if (l3header -> dest == ALL_NEIGHBORS) {
         if (search_broadcast_pkt_list(l3header -> src, l3header -> packet_id) == 1) {
            //Node is already in the list, don't forward.
            free(l3header_copy);
            return 0;
         }
         fish_l4.fish_l4_receive(l4frame, len - sizeof(struct fishheader),l3header -> proto, l3header -> src);
      }
      if (!(l3header -> src == ALL_NEIGHBORS && l3header -> dest == ALL_NEIGHBORS)) {
         fish_l3.fish_l3_forward(l3copy, len);
      }
      free(l3header_copy);
   }
   return 0;
}

int my_fish_l3_send(void *l4frame, int len, fnaddr_t dst_addr,
               uint8_t proto, uint8_t ttl)
{
   if (len < 0 || (size_t)len > MTU) {
      return 0;
   }
   int l3len = len + (int)sizeof(struct fishheader);
   void* l3frame = malloc(l3len);
   struct fishheader *l3header = (struct fishheader*)l3frame;
   l3header -> src = fish_getaddress();
   l3header -> dest = dst_addr;
   l3header -> proto = proto;
   l3header -> ttl = (ttl == 0 || ttl > MAX_TTL) ? MAX_TTL : ttl;
   l3header -> packet_id = fish_next_pktid();
   memcpy((uint8_t*)l3frame + sizeof(struct fishheader),l4frame,len);
   fish_l3.fish_l3_forward(l3frame, l3len);
   free(l3frame);
   return 0;
}

int my_fish_l3_forward(void *l3frame, int len)
{
   if (len < 0 || (size_t)len > MTU || (size_t)len < sizeof(struct fishheader)) {
      return 0;
   }
   struct fishheader *l3header = (struct fishheader*)l3frame;
   if (l3header -> ttl == 0 && l3header -> dest != fish_getaddress()) {
      fish_fcmp.send_fcmp_response(l3frame,len,1);
      return 0;
   }
   fnaddr_t dest_addr = fish_fwd.longest_prefix_match(l3header -> dest);
   if (dest_addr == 0) {
      fish_fcmp.send_fcmp_response(l3frame,len,2);
      return 0;
   }
   fish_l2.fish_l2_send(l3frame,dest_addr,len,FISHNET);
   return 0;
}

// Callback to broadcast DV advertisement
void my_timed_event(void *param)
{
}

// Full functionality
void* my_add_fwtable_entry(fnaddr_t dst, int prefix_length, fnaddr_t next_hop,
                   int metric, char type, void *user_data)
{
   struct fw_table_entry *entry = malloc(sizeof(struct fw_table_entry));
   entry->prefix_length = prefix_length;
   entry->prefix_dest = dst;
   entry->next_hop = next_hop;
   entry->metric = metric;
   entry->type = type;
   entry->user_data = user_data;
   entry->next = fw_table;
   if (fw_table == NULL) {
      fw_table = entry;
   }
   else {
      entry->next = fw_table;
      fw_table = entry;
   }
   return entry;
}

void* my_remove_fwtable_entry(void *route_key)
{
   struct fw_table_entry *key = (struct fw_table_entry*)route_key;
   struct fw_table_entry *curr = fw_table;
   struct fw_table_entry *prev = NULL;
   while (curr != NULL && curr != key) {
      prev = curr;
      curr = curr->next;
   }
   if (curr != NULL && curr == key) {

      if (prev == NULL) {
         fw_table = curr -> next;
      }
      else {
         prev -> next = curr -> next;
      }
      void* user_data = curr -> user_data;
      free(curr);
      return user_data;
   }
   return NULL;
}

int my_update_fwtable_metric(void *route_key, int new_metric)
{
   struct fw_table_entry *key = (struct fw_table_entry*)route_key;
   struct fw_table_entry *curr = fw_table;
   while (curr != NULL && curr != key) {
      curr = curr->next;
   }
   if (curr != NULL) {
      curr -> metric = new_metric;
      return true;
   }
   return false;
}

void cleanup_fwtable()
{
   struct fw_table_entry *curr = fw_table;
   struct fw_table_entry *prev = NULL;
   while (curr != NULL) {
      prev = curr;
      curr = curr->next;
      free(prev);
   }
   fw_table = NULL;
}

fnaddr_t my_longest_prefix_match(fnaddr_t addr)
{
   struct fw_table_entry *best = NULL;
   struct fw_table_entry *curr = fw_table;
   uint32_t address = ntohl(addr);
   while (curr != NULL) {
      uint32_t prefix = ntohl(curr -> prefix_dest);
      uint32_t mask = curr -> prefix_length == 0
    ? 0
    : UINT32_MAX << (32 - curr->prefix_length);
      if ((address & mask) == (prefix & mask)) {
         if (best == NULL && curr != NULL) {
            best = curr;
         }
         else if (curr->prefix_length > best->prefix_length ||
           (curr->prefix_length == best->prefix_length &&
            curr->metric < best->metric)){
               best = curr;
         }
      }
      curr = curr->next;
   }
   if (best != NULL) {
      return best -> next_hop;
   }
   return 0;
}
#endif

int main(int argc, char **argv)
{
	struct sigaction sa;
   int arg_offset = 1;

   /* Verify and parse the command line parameters */
	if (argc != 2 && argc != 3 && argc != 4)
	{
		printf("Usage: %s [-noprompt] <fishhead address> [<fn address>]\n", argv[0]);
		return 1;
	}

   if (0 == strcasecmp(argv[arg_offset], "-noprompt")) {
      noprompt = 1;
      arg_offset++;
   }

   /* Install the signal handler */
	sa.sa_handler = sigint_handler;
	sigfillset(&sa.sa_mask);
	sa.sa_flags = 0;
	if (-1 == sigaction(SIGINT, &sa, NULL))
	{
		perror("Couldn't set signal handler for SIGINT");
		return 2;
	}

   /* Set up debugging output */
#ifdef DEBUG
	fish_setdebuglevel(FISH_DEBUG_INTERNAL);
	// fish_setdebuglevel(FISH_DEBUG_ALL);
#else
	fish_setdebuglevel(FISH_DEBUG_NONE);
#endif
	fish_setdebugfile(stdout);

   /* Join the fishnet */
	if (argc-arg_offset == 1)
		fish_joinnetwork(argv[arg_offset]);
	else
		fish_joinnetwork_addr(argv[arg_offset], fn_aton(argv[arg_offset+1]));

   /* Install the command line parsing callback */
   fish_keybhook(keyboard_callback);
   if (!noprompt)
      printf("> ");
   fflush(stdout);

#ifdef L2_IMPL
   // Examples of overriding function pointers for program 2 base functionality
   fish_l2.fishnode_l2_receive = &my_fishnode_l2_receive;
   fish_l2.fish_l2_send = &my_fish_l2_send;
   fish_arp.arp_received = &my_arp_received;
   fish_arp.send_arp_request = &my_send_arp_request;
   // Full functionality functions
   fish_arp.add_arp_entry = &my_add_arp_entry;
   fish_arp.resolve_fnaddr = &my_resolve_fnaddr;
#endif

#ifdef L3_IMPL
   fish_l3.fishnode_l3_receive = &my_fishnode_l3_receive;
   fish_l3.fish_l3_send = &my_fish_l3_send;
   fish_l3.fish_l3_forward = &my_fish_l3_forward;
   // Set up a callback to broadcast DV advertisement
   fish_scheduleevent(0, &my_timed_event, NULL);
   // Full functionality
   fish_fwd.add_fwtable_entry = &my_add_fwtable_entry;
   fish_fwd.remove_fwtable_entry = &my_remove_fwtable_entry;
   fish_fwd.update_fwtable_metric = &my_update_fwtable_metric;
   fish_fwd.longest_prefix_match = &my_longest_prefix_match;
#endif

#if 1
   /* Enable the built-in neighbor protocol implementation.  This will discover
    * one-hop routes in your fishnet.  The link-state routing protocol requires
    * the neighbor protocol to be working, whereas it is redundant with DV.
    * Running them both doesn't break the fishnode, but will cause extra routing
    * overhead */
   fish_enable_neighbor_builtin( 0
         | NEIGHBOR_USE_LIBFISH_NEIGHBOR_DOWN
      );
#endif

   /* Enable the link-state routing protocol.  This requires the neighbor
    * protocol to be enabled. */
   // fish_enable_lsarouting_builtin(0);

#if 0
   /* Full-featured DV routing.  I suggest NOT using this until you have some
    * reasonable expectation that your code works.  This generates a lot of
    * routing traffic in fishnet */

   fish_enable_dvrouting_builtin( 0
         | DVROUTING_WITHDRAW_ROUTES
         | DVROUTING_TRIGGERED_UPDATES
         | RVROUTING_USE_LIBFISH_NEIGHBOR_DOWN
         | DVROUTING_SPLIT_HOR_POISON_REV
         | DVROUTING_KEEP_ROUTE_HISTORY
    );
#endif

   /* Execute the libfish event loop */
	fish_main();

   /* Clean up and exit */
   if (!noprompt)
      printf("\n");
   fish_keybhook(NULL);

	printf("Fishnode exiting cleanly.\n");

#ifdef L2_IMPL
   while (arp_cache != NULL) {
      struct arp_entry *entry = arp_cache;
      fn_l2addr_t invalid = {0};
      complete_arp_callbacks(entry, invalid);
      arp_invalidate_entry(entry);
   }
#endif
#ifdef L3_IMPL
   while (broadcast_list != NULL) {
      struct seen_packet *entry = broadcast_list;
      broadcast_list = entry->next;
      free(entry);
   }
   cleanup_fwtable();
#endif
   fishnet_cleanup();
	return 0;
}
