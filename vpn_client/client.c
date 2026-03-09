# include "vpn.h"

// #include <linux/if_ether.h>
// #include <linux/if.h>

// // 構造一個簡單的 UDP 封包
// int build_packet(char *buf) {
//     struct ether_header *eth = (struct ether_header *)buf;
//     struct iphdr *ip = (struct iphdr *)(buf + sizeof(struct ether_header));
//     struct udphdr *udp = (struct udphdr *)(buf + sizeof(struct ether_header) + sizeof(struct iphdr));
//     char *payload = buf + sizeof(struct ether_header) + sizeof(struct iphdr) + sizeof(struct udphdr);

//     // Ethernet
//     memset(eth->ether_dhost, 0xff, ETH_ALEN);  // 目的 MAC
//     memset(eth->ether_shost, 0xaa, ETH_ALEN);  // 源 MAC
//     eth->ether_type = htons(ETH_P_IP);

//     // IP
//     ip->version = 4;
//     ip->ihl = 5;
//     ip->ttl = 64;
//     ip->protocol = IPPROTO_UDP;
//     ip->saddr = inet_addr("192.168.2.3");
//     ip->daddr = inet_addr("192.168.2.2");
//     ip->tot_len = htons(sizeof(struct iphdr) + sizeof(struct udphdr) + 12);
//     ip->check = 0;

//     // UDP
//     udp->source = htons(12345);
//     udp->dest = htons(12345);
//     udp->len = htons(sizeof(struct udphdr) + 12);
//     udp->check = 0;

//     // Payload
//     memcpy(payload, "Hello VPN!\n", 12);

//     return sizeof(struct ether_header) + sizeof(struct iphdr) + sizeof(struct udphdr) + 12;
// }

int main(int argc, char *argv[])
{
    int sock;                        // Socket descriptor 
    struct sockaddr_in servAddr; 
    unsigned short servPort;
    char *servIP;
    char tapString[BUFSIZE];
    char tapBuffer[BUFSIZE];
    char packet[BUFSIZE];
    unsigned int stringLen;
    
    if ( ( argc < 2 ) || (argc > 3 ) )    // Test for correct number of arguments 
    {
       fprintf( stderr, "Usage: %s <Server IP> [<Port>]\n", argv[0] );
    //    fprintf( stderr, "In hw07 case: ./client 192.168.2.2 9999\n");
       exit(1);
    }

    servIP = argv[1];             // First arg: server IP address (dotted quad) 

    if ( argc == 3 )
    {
        // Use given port, if any 
        servPort = atoi(argv[2]); 
    }
    else
    {
        // 7 is the well-known port for the echo service
        servPort = 7;  
    } 

    int tapfd = create_tapfd( TAP_CLIENT_NAME, TAP_CLIENT_IPADDR);

    // Create a reliable, stream socket using TCP 
    if ( ( sock = socket(PF_INET, SOCK_STREAM, IPPROTO_TCP ) ) < 0 )
    {
        perror("socket() failed");
        exit(1);
    }
    
    // Construct the server address structure 
    memset(&servAddr, 0, sizeof(servAddr));     // Zero out structure 
    servAddr.sin_family      = AF_INET;             // Internet address family 
    servAddr.sin_addr.s_addr = inet_addr(servIP);   // Server IP address 
    servAddr.sin_port        = htons(servPort); // Server port 

    // Establish the connection to the echo server 
    if ( connect( sock, (struct sockaddr *) &servAddr, sizeof( servAddr ) ) < 0 )
    {
        perror( "connect() failed" );
        exit(1);
    }

    // Initialize OpenSSL
    SSL_library_init();
    SSL_load_error_strings();   
    OpenSSL_add_ssl_algorithms();
    
    const SSL_METHOD *method;
    method = TLS_client_method();
    SSL_CTX *ctx;
    ctx = SSL_CTX_new( method );
    
    if( !ctx )
    {
        perror( "Unable to create SSL context" );
        ERR_print_errors_fp(stderr);
        exit(1);
    }
    if (!SSL_CTX_load_verify_locations(ctx, "ca.crt", NULL)) {
        ERR_print_errors_fp(stderr);
        exit(1);
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);

    SSL *ssl = SSL_new( ctx );
    SSL_set_fd( ssl, sock );
    
    if ( SSL_connect( ssl ) <= 0 )
    {
        perror( "Unable to setup an SSL connection" );
        ERR_print_errors_fp(stderr);
        exit(1);
    }

    int                     epfd;                   // EPOLL File Descriptor. 
    struct epoll_event      ev;                     // Used for EPOLL.
    struct epoll_event      events[MAXCLIENT + 2];  // Used for EPOLL.
    int                     noEvents;               // EPOLL event number.
    
    epfd = epoll_create1( 0 );	

    ev.data.fd = STDIN_FILENO;
    ev.events = EPOLLIN | EPOLLET;
    epoll_ctl( epfd, EPOLL_CTL_ADD, STDIN_FILENO, &ev );  

    ev.data.fd = tapfd;
    ev.events = EPOLLIN | EPOLLET;
    epoll_ctl( epfd, EPOLL_CTL_ADD, tapfd, &ev );

    int running = 1;
    uint32_t send_cont = 0, recv_cont = 0;
    printf("Working...\n");
    while ( running )
    {
        noEvents = epoll_wait( epfd, events, MAXCLIENT + 2 , ( 10 * 1000 ) );
        
        if ( noEvents <= 0 ) 
        {
            printf("No echo requests for 10 secs...VPN still alive\n" );
            continue; 
        }

        bzero( tapString, BUFSIZE );
        bzero( tapBuffer, BUFSIZE );

        for( int i = 0 ; i < noEvents ; i++ )
        {
            if( events[i].events & EPOLLIN && STDIN_FILENO == events[i].data.fd )
            {
                printf("Shutting down VPN\n");
                getchar();
                running = 0;
                continue;
            }
            else if ( events[i].events & EPOLLIN && tapfd == events[i].data.fd )
            {

                if ((stringLen = read(tapfd, tapString, BUFSIZE)) < 0) {
                    perror("read from tap");
                    break;
                }
                struct ether_header *eth = (struct ether_header *)tapString;
                if(!is_in_same_subnet(TAP_CLIENT_NAME, NETMASK, servIP) 
                    && ntohs(eth->ether_type) == ETHERTYPE_IP){
                    printf("----------------------------\n\n");
                    printf("Not target pocket: \n");
                    print_header(tapString);
                    printf("\n----------------------------\n\n");
                    continue;
                }

                printf("----------------------------\n\n");
                printf("send pocket no.%d: \n", ++send_cont);
                print_header(tapString);
                printf("\n----------------------------\n\n");


                if (SSL_write(ssl, tapString, stringLen) < 0) {
                    perror("SSL_write error");
                    ERR_print_errors_fp(stderr);
                    exit(1);
                }
            }

        }

        // // ➤ TLS 接收回應
        // int nrecv = SSL_read(ssl, tapBuffer, BUFSIZE);
        // if (nrecv <= 0) {
        //     perror("SSL_read");
        //     ERR_print_errors_fp(stderr);
        //     break;
        // }

        // // ➤ 寫回 TAP（模擬來自遠端的封包）
        // write(tapfd, tapBuffer, nrecv);
        





        
        // printf("Received"); 
        // if ( ( bytesRcvd = SSL_read( ssl, tapBuffer, BUFSIZE) ) <= 0 )
        // {
        //     perror("recv() failed or connection closed prematurely");
        //     ERR_print_errors_fp(stderr);
        //     exit(1);
        // }

        // int nwriteback = write(tapfd, tapBuffer, bytesRcvd);
        // if (nwriteback < 0) {
        //     perror("write to TAP interface");
        //     exit(1);
        // }
        // if ((bytesRcvd = read(tapfd, echoBuffer, BUFSIZE)) < 0) {
        //     perror("read from TAP interface");
        //     exit(1);
        // }

        // printf( "(%d): ", bytesRcvd );
        // printf( "%s", echoBuffer);      // Print the echo buffer 
        
    }

    printf("\n");    // Print a final linefeed 
    
    SSL_free(ssl);
    close(sock);
    SSL_CTX_free(ctx); 
    close( tapfd );
    return 0;
}

