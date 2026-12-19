//
// Created by cbrack02 on 10/12/26.
//

#ifndef FISHNODE_FISHNODE_H
#define FISHNODE_FISHNODE_H
#include "fish.h"
#define EXPIRE_TIME 180
void my_send_arp_response(fn_l2addr_t l2addr, fnaddr_t l3addr);
void my_resolve_fnaddr(fnaddr_t addr, arp_resolution_cb cb, void *param);
void my_arp_cb(fn_l2addr_t l2addr, void* l2frame);
struct arp_entry* find_arp_entry(fnaddr_t addr);
void arp_invalidate_entry(void* entry);

/* L3 packet handling and forwarding-table hooks. */
int my_fishnode_l3_receive(void *l3frame, int len, uint8_t protocol);
int my_fish_l3_send(void *l4frame, int len, fnaddr_t dst_addr,
                    uint8_t proto, uint8_t ttl);
int my_fish_l3_forward(void *l3frame, int len);
void my_timed_event(void *param);
void *my_add_fwtable_entry(fnaddr_t dst, int prefix_length, fnaddr_t next_hop,
                           int metric, char type, void *user_data);
void *my_remove_fwtable_entry(void *route_key);
int my_update_fwtable_metric(void *route_key, int new_metric);
fnaddr_t my_longest_prefix_match(fnaddr_t addr);
enum l2_protocol {
    FISHNET = 1,
    ARP = 2,
    NEIGHBOR = 3,
    DVR = 4
 };
enum arp_type {
    REQUEST = 1,
    RESPONSE = 2
 };
enum arp_state {
    RESOLVED = 1,
    INCOMPLETE = 2,
    DOWN = 3
 };
struct __attribute__((packed))l2header {
    fn_l2addr_t dest;
    fn_l2addr_t src;
    uint16_t checksum;
    uint16_t length;
    uint8_t proto;
};
struct __attribute__((packed))fishheader{
    uint8_t ttl;
    uint8_t proto;
    uint32_t packet_id;
    fnaddr_t src;
    fnaddr_t dest;
};
struct __attribute__((packed))arpheader {
    uint32_t type;
    fnaddr_t queried_l3;
    fn_l2addr_t l2;
};
typedef struct arp_entry {
    fn_l2addr_t l2;
    fnaddr_t l3;
    time_t expire;
    uint16_t state;
    struct arp_cb* cb;
    void* param;
    struct arp_entry *next;
    event monitor;
    int retries;
}arp_entry_t;
struct arp_cb {
    arp_resolution_cb cb;
    void* packet;
    struct arp_cb* next;
};
struct ACParam {
    fnaddr_t l3;
    fn_l2addr_t l2;
    int to;
    int success;
    int start_time;
    int retry_cnt;
    int called;
    int addit;
    fnaddr_t qL3;
    int schedule;
};
struct seen_packet {
    fnaddr_t source;
    uint32_t packet_id;
    struct seen_packet *next;
};
struct fw_table_entry {
    fnaddr_t prefix_dest;
    uint32_t prefix_length;
    fnaddr_t next_hop;
    uint32_t metric;
    char type;
    void* user_data;
    struct fw_table_entry *next;
};
#define L2_HEADER_LEN 0X11
#endif //FISHNODE_FISHNODE_H
