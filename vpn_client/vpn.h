#pragma once
#include <arpa/inet.h>  // for sockaddr_in and inet_addr(), inet_ntoa()
#include <errno.h>
#include <fcntl.h>          // for fcntl() 
#include <stdio.h>      // for printf() and fprintf() 
#include <stdlib.h>     // for atoi() and exit() 
#include <string.h>     // for memset() 
#include <unistd.h>     // for close() 

#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/udp.h>
#include <netinet/tcp.h>
#include <net/ethernet.h>
#include <net/if.h>         // struct ifreq

#include <sys/epoll.h>
#include <sys/types.h>      // open
#include <sys/stat.h>       // open
#include <sys/socket.h> // for socket(), bind(), connect(), send(), and recv() 
#include <sys/ioctl.h>      // ioctl
#include <sys/time.h>       // for struct timeval {} 

#include <linux/if_tun.h>   // tun/tap

#include <openssl/crypto.h>
#include <openssl/ssl.h>
#include <openssl/err.h>

#define MAXPENDING 5        // Maximum outstanding connection requests
#define MAXCLIENT  100	    // Maximum users
#define BUFSIZE 1024	    // Buffer Size

#define TAP_CLIENT_NAME "tap_client"
#define TAP_CLIENT_IPADDR "192.168.2.3"
#define TAP_GATEWAY_NAME "tap_gateway"
#define TAP_GATEWAY_IPADDR "192.168.2.1"
#define TAP_SERVER_NAME "tap_server"
#define TAP_SERVER_IPADDR "192.168.2.2"
#define NETMASK "255.255.255.0"

int tap_alloc( char *dev, int flags );
int set_ip( char *dev, char *ipaddr, char *netmask );
int create_tapfd( char *name, char *addr);
int is_in_same_subnet(const char *local_ip_str, const char *netmask_str, const char *dst_ip_str);
void __print_ethernet_header(const unsigned char *buf);
void __print_ip_header(const unsigned char *buf);
void __print_tcp_header(const unsigned char *buf);
void __print_udp_header(const unsigned char *buf);
void print_header(const unsigned char *buf);
