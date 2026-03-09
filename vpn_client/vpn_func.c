#include "vpn.h"

// ----------- from tun_exp ----------- 

int tap_alloc( char *dev, int flags )
{
    struct ifreq ifr;
    int fd, err;
    char *clonedev = "/dev/net/tun";

    if( ( fd = open( clonedev , O_RDWR ) ) < 0 ) 
    {
        perror( "Opening /dev/net/tun" );
        return fd;
    }

    memset( &ifr, 0, sizeof( ifr ) );

    ifr.ifr_flags = flags;
    
    // Set the interface name.
    if ( strlen( dev ) > 0 ) 
    {
        strncpy( ifr.ifr_name, dev, IFNAMSIZ );
    }

    if( ( err = ioctl( fd, TUNSETIFF, (void *)&ifr ) ) < 0 ) 
    {
        perror( "ioctl(TUNSETIFF)" );
        close( fd );
        return err;
    }

    return fd;
}

int set_ip( char *dev, char *ipaddr, char *netmask )
{
    struct ifreq ifr;
    int err;
    
    // ioctl needs one fd as an input.
    // Request kernel to give me an unused fd. 
    int fd = socket( PF_INET, SOCK_DGRAM, IPPROTO_IP );
    
    // Set the interface name.
    if ( *dev ) 
    {
        strncpy( ifr.ifr_name, dev, IFNAMSIZ );
    }
    ifr.ifr_addr.sa_family = AF_INET;
    
    // Set IP address
    // The structure of ifr.ifr_addr.sa_data is "struct sockaddr"
    // struct sockaddr
    // {
    //      unsigned short    sa_family;
    //      char              sa_data[14];
    // }
    // This is why +2 is used.
    if( ( err = inet_pton( AF_INET, ipaddr, ifr.ifr_addr.sa_data + 2 ) ) != 1 )
    {
        perror( "Error IP address." );
        close( fd );
        return err;
    }
    if( ( err = ioctl( fd, SIOCSIFADDR, &ifr ) ) < 0 )
    {
        perror( "IP: ioctl(SIOCSIFADDR)" );
        close( fd );
        return err;
    }
    
    // Set netmask
    if( ( err = inet_pton( AF_INET, netmask, ifr.ifr_addr.sa_data + 2 ) ) != 1 )
    {
        perror( "Error IP address." );
        close( fd );
        return err;
    }
    if( ( err = ioctl( fd, SIOCSIFNETMASK, &ifr ) ) < 0 )
    {
        perror( "Netmask: ioctl(SIOCSIFNETMASK)" );
        close( fd );
        return err;
    }
    
    // Enable the interface
    // Get the interface flag first and add IFF_UP | IFF_RUNNING.
    if( ( err = ioctl( fd, SIOCGIFFLAGS, &ifr ) ) < 0 )
    {
        perror( "ioctl(SIOCGIFFLAGS)" );
        close( fd );
        return err;
    }
    ifr.ifr_flags |= ( IFF_UP | IFF_RUNNING );
    if( ( err = ioctl( fd, SIOCSIFFLAGS, &ifr ) ) < 0 )
    {
        perror( "ioctl(SIOCSIFFLAGS)" );
        close( fd );
        return err;
    }
    
    close( fd );
    
    return 1;
}

int create_tapfd( char *name, char *addr)
{
    char    ifname[IFNAMSIZ];
    char    ipaddr[16];
    char    netmask[16];
    int     tapfd = 0;
    
    memset( ifname, 0, IFNAMSIZ );
    memset( ipaddr, 0, 16 );
    memset( netmask, 0, 16 );

    strncpy( ifname, name, IFNAMSIZ - 1 );
    strncpy( ipaddr, addr, 15 );
    strncpy( netmask, "255.255.255.0", 15 );
    
    if( ( tapfd = tap_alloc( ifname, IFF_TAP | IFF_NO_PI ) ) < 0 )
    {
        printf( "Create TUN/TAP interface fail!!\n" );
    }
    set_ip( ifname, ipaddr, netmask );
    
    return tapfd;
}

// ----------- from tun_exp ----------- 

int is_in_same_subnet(const char *local_ip_str, const char *netmask_str, const char *dst_ip_str) {
    struct in_addr local_ip, netmask, dst_ip;

    inet_aton(local_ip_str, &local_ip);
    inet_aton(netmask_str, &netmask);
    inet_aton(dst_ip_str, &dst_ip);

    if ((local_ip.s_addr & netmask.s_addr) == (dst_ip.s_addr & netmask.s_addr)) {
        return 1;
    } else {
        return 0;
    }
}

void __print_ethernet_header(const unsigned char *buf) {
    struct ether_header *eth = (struct ether_header *)buf;
    printf("Ethernet Header\n");
    printf("  Src MAC: %02x:%02x:%02x:%02x:%02x:%02x\n",
           eth->ether_shost[0], eth->ether_shost[1], eth->ether_shost[2],
           eth->ether_shost[3], eth->ether_shost[4], eth->ether_shost[5]);
    printf("  Dst MAC: %02x:%02x:%02x:%02x:%02x:%02x\n",
           eth->ether_dhost[0], eth->ether_dhost[1], eth->ether_dhost[2],
           eth->ether_dhost[3], eth->ether_dhost[4], eth->ether_dhost[5]);
    printf("  EtherType: 0x%04x\n", ntohs(eth->ether_type));
}

void __print_ip_header(const unsigned char *buf) {
    struct iphdr *ip = (struct iphdr *)buf;
    struct in_addr src_addr, dst_addr;
    src_addr.s_addr = ip->saddr;
    dst_addr.s_addr = ip->daddr;

    printf("IP Header\n");
    printf("  Version: %d\n", ip->version);
    printf("  Header Length: %d bytes\n", ip->ihl * 4);
    printf("  Total Length: %d\n", ntohs(ip->tot_len));
    printf("  Protocol: %d\n", ip->protocol);
    printf("  Src IP: %s\n", inet_ntoa(src_addr));
    printf("  Dst IP: %s\n", inet_ntoa(dst_addr));
}

void __print_tcp_header(const unsigned char *buf) {
    struct tcphdr *tcp = (struct tcphdr *)buf;
    printf("TCP Header\n");
    printf("  Src Port: %d\n", ntohs(tcp->source));
    printf("  Dst Port: %d\n", ntohs(tcp->dest));
    printf("  Sequence Number: %u\n", ntohl(tcp->seq));
    printf("  Ack Number: %u\n", ntohl(tcp->ack_seq));
    printf("  Header Length: %d bytes\n", tcp->doff * 4);
    printf("  Flags: ");
    if (tcp->urg) printf("URG ");
    if (tcp->ack) printf("ACK ");
    if (tcp->psh) printf("PSH ");
    if (tcp->rst) printf("RST ");
    if (tcp->syn) printf("SYN ");
    if (tcp->fin) printf("FIN ");
    printf("\n");
}

void __print_udp_header(const unsigned char *buf) {
    struct udphdr *udp = (struct udphdr *)buf;
    printf("UDP Header\n");
    printf("  Src Port: %d\n", ntohs(udp->source));
    printf("  Dst Port: %d\n", ntohs(udp->dest));
    printf("  Length: %d\n", ntohs(udp->len));
}

void print_header(const unsigned char *buf) {

    __print_ethernet_header(buf);

    struct ether_header *eth = (struct ether_header *)buf;
    if (ntohs(eth->ether_type) == ETHERTYPE_IP) {
        struct iphdr *ip = (struct iphdr *)(buf + sizeof(struct ether_header));
        __print_ip_header((unsigned char *)ip);

        if (ip->protocol == IPPROTO_TCP) {
            struct tcphdr *tcp = (struct tcphdr *)((unsigned char *)ip + ip->ihl*4);
            __print_tcp_header((unsigned char *)tcp);
        } else if (ip->protocol == IPPROTO_UDP) {
            struct udphdr *udp = (struct udphdr *)((unsigned char *)ip + ip->ihl*4);
            __print_udp_header((unsigned char *)udp);
        }
    } else {
        printf("Non-IP packet\n");
    }

    return;
}

