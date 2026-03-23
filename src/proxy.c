#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <dlfcn.h>
#include <errno.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <sys/socket.h>
#include <netinet/in.h>
#define MAX_SOCKS 4096

__thread int in_hook = 0;

/* ------------------ CONFIG ------------------ */
static const char *socks5_host = "192.168.137.170";
static int socks5_port = 10808;
static const char *socks5_user = NULL; // set to username if required
static const char *socks5_pass = NULL; // set to password if required

/* ------------------ REAL FUNCTIONS ------------------ */
static int (*real_socket)(int,int,int);
static int (*real_connect)(int,const struct sockaddr*,socklen_t);
static int (*real_getaddrinfo)(const char*,const char*,const struct addrinfo*,struct addrinfo**);
static int (*real_sendto)(int,const void*,size_t,int,const struct sockaddr*,socklen_t);
static int (*real_recvfrom)(int,void*,size_t,int,struct sockaddr*,socklen_t*);

/* ------------------ UTILS ------------------ */
static int read_full(int fd, void *buf, size_t len) {
    size_t total=0;
    while(total<len) {
        ssize_t n = read(fd,(char*)buf+total,len-total);
        if(n<=0) return -1;
        total+=n;
    }
    return 0;
}

static int write_full(int fd,const void *buf,size_t len){
    size_t total=0;
    while(total<len){
        ssize_t n = write(fd,(char*)buf+total,len-total);
        if(n<=0) return -1;
        total+=n;
    }
    return 0;
}

static int assert_log(int condition, const char *msg) {
    if (!condition) {
        fprintf(stderr, "[proxy] ASSERTION FAILED: %s\n", msg);
        abort();
    }
    return condition;
}

typedef enum { SOCK_NONE = 0, SOCK_TCP, SOCK_UDP } sock_type_t;

typedef struct {
    sock_type_t type;
    int udp_relay_sock;
    struct sockaddr_in udp_relay_addr;
} sock_info_t;

static sock_info_t sock_table[MAX_SOCKS];

/* ------------------ INIT ------------------ */
__attribute__((constructor))
static void init(void){
    real_socket = dlsym(RTLD_NEXT,"socket");
    real_connect = dlsym(RTLD_NEXT,"connect");
    // real_getaddrinfo = dlsym(RTLD_NEXT,"getaddrinfo");
    real_sendto = dlsym(RTLD_NEXT,"sendto");
    real_recvfrom = dlsym(RTLD_NEXT,"recvfrom");    
    fprintf(stderr,"[proxy] loaded socks5 server: %s:%d\n", socks5_host, socks5_port);
}

/* ------------------ SOCKS5 HANDSHAKE ------------------ */
static int socks5_handshake(int proxy_socket, struct sockaddr_in *target){
    unsigned char buf[512];
    int ok=0;

    struct timeval tv = {5,0};
    setsockopt(proxy_socket, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(proxy_socket, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    /* ---- greeting ---- */
    if(socks5_user && socks5_pass){
        buf[0]=0x05; buf[1]=0x02; buf[2]=0x00; buf[3]=0x02;
        if(write_full(proxy_socket,buf,4)<0) goto fail;
        if(read_full(proxy_socket,buf,2)<0) goto fail;

        if(buf[1]==0x02){
            size_t ulen=strlen(socks5_user);
            size_t plen=strlen(socks5_pass);
            buf[0]=0x01; buf[1]=ulen;
            memcpy(buf+2,socks5_user,ulen);
            buf[2+ulen]=plen;
            memcpy(buf+3+ulen,socks5_pass,plen);
            if(write_full(proxy_socket,buf,3+ulen+plen)<0) goto fail;
            if(read_full(proxy_socket,buf,2)<0) goto fail;
            if(buf[1]!=0x00) goto fail;
        }else if(buf[1]!=0x00) goto fail;
    }else{
        buf[0]=0x05; buf[1]=0x01; buf[2]=0x00;
        if(write_full(proxy_socket,buf,3)<0) goto fail;
        if(read_full(proxy_socket,buf,2)<0) goto fail;
        if(buf[1]!=0x00) goto fail;
    }

    fprintf(stderr,"[proxy] SOCKS5 Authentication OK\n");

    /* ---- CONNECT ---- */
    buf[0]=0x05; buf[1]=0x01; buf[2]=0x00; buf[3]=0x01;
    memcpy(buf+4,&target->sin_addr.s_addr,4);
    memcpy(buf+8,&target->sin_port,2);
    if(write_full(proxy_socket,buf,10)<0) goto fail;

    /* ---- reply ---- */
    if(read_full(proxy_socket,buf,4)<0) goto fail;
    if(buf[1]!=0x00) goto fail;

    int atyp = buf[3];
    int addrlen=0;
    if(atyp==0x01) addrlen=4;
    else if(atyp==0x04) addrlen=16;
    else if(atyp==0x03){
        if(read_full(proxy_socket,buf+4,1)<0) goto fail;
        addrlen=buf[4];
    }

    if(read_full(proxy_socket,buf+4+(atyp==0x03?1:0),addrlen+2)<0) goto fail;

    ok=1;
fail:
    if(!ok){
        close(proxy_socket);
        errno=ECONNREFUSED;
        return -1;
    }
    return 0;
}

/* ------------------ CONNECT HOOK ------------------ */
int connect(int sockfd, const struct sockaddr *target_addr, socklen_t addrlen){
    if(in_hook) return real_connect(sockfd,target_addr,addrlen);
    in_hook=1;

    if(target_addr->sa_family!=AF_INET){
        in_hook=0;
        return real_connect(sockfd,target_addr,addrlen);
    }

    if(sockfd<0 || sockfd>=MAX_SOCKS){
        in_hook=0;
        return real_connect(sockfd,target_addr,addrlen);
    }

    if(sock_table[sockfd].type == SOCK_UDP){
        // Setup UDP relay
        int relay_sock = real_socket(AF_INET, SOCK_DGRAM, 0);
        if(relay_sock < 0){
            fprintf(stderr,"[proxy] failed to create UDP relay socket\n");
            in_hook=0;
            return -1;
        }

        struct sockaddr_in relay_addr;
        memset(&relay_addr, 0, sizeof(relay_addr));
        relay_addr.sin_family = AF_INET;
        relay_addr.sin_port = htons(0); // any port
        inet_pton(AF_INET, socks5_host, &relay_addr.sin_addr);

        if(bind(relay_sock, (struct sockaddr*)&relay_addr, sizeof(relay_addr)) < 0){
            fprintf(stderr,"[proxy] failed to bind UDP relay socket\n");
            close(relay_sock);
            in_hook=0;
            return -1;
        }

        sock_table[sockfd].udp_relay_sock = relay_sock;
        sock_table[sockfd].udp_relay_addr = relay_addr;

        fprintf(stderr,"[proxy] UDP relay setup for %d\n", sockfd);
        in_hook=0;
        return 0; // Don't actually connect for UDP
    }
    assert_log(sock_table[sockfd].type == SOCK_TCP, "Invalid socket type in connect hook");
    // For TCP, we hijack the connection to go through the SOCKS5 proxy
    struct sockaddr_in *orig = (struct sockaddr_in*)target_addr;
    char ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET,&orig->sin_addr,ip,sizeof(ip));
    fprintf(stderr,"[proxy] TARGET %s:%d\n",ip,ntohs(orig->sin_port));

    int proxy_socket = real_socket(AF_INET,SOCK_STREAM,0);
    if(proxy_socket<0){
        fprintf(stderr,"[proxy] failed to create socket\n");
        in_hook=0;
        return -1;
    }

    struct sockaddr_in proxy;
    memset(&proxy,0,sizeof(proxy));
    proxy.sin_family=AF_INET;
    proxy.sin_port=htons(socks5_port);
    inet_pton(AF_INET,socks5_host,&proxy.sin_addr);

    if(real_connect(proxy_socket,(struct sockaddr*)&proxy,sizeof(proxy))<0){
        fprintf(stderr,"[proxy] failed to connect to SOCKS5\n");
        goto fail;
    }

    if(socks5_handshake(proxy_socket,orig)<0){
        fprintf(stderr,"[proxy] SOCKS5 handshake failed\n");
        goto fail;
    }

    /* ---- hijack app socket ---- */
    if(proxy_socket != sockfd){
        if(dup2(proxy_socket,sockfd)<0){
            perror("[proxy] dup2 failed");
            goto fail;
        }
        close(proxy_socket);
    }

    in_hook=0;
    return 0;

fail:
    close(proxy_socket);
    in_hook=0;
    errno=ECONNREFUSED;
    return -1;
}

/* ------------------ DNS HOOK (SOCKS5h dummy) ------------------ */
// int getaddrinfo(const char *node,const char *service,const struct addrinfo *hints,struct addrinfo **res){
//     if(in_hook) return real_getaddrinfo(node,service,hints,res);
//     in_hook=1;

//     struct addrinfo *ai = calloc(1,sizeof(struct addrinfo));
//     struct sockaddr_in *addr = calloc(1,sizeof(struct sockaddr_in));
//     addr->sin_family=AF_INET;
//     addr->sin_port = service ? htons(atoi(service)) : 0;
//     addr->sin_addr.s_addr = inet_addr("8.8.8.8"); // dummy

//     ai->ai_family=AF_INET;
//     ai->ai_socktype=SOCK_STREAM;
//     ai->ai_addrlen=sizeof(struct sockaddr_in);
//     ai->ai_addr=(struct sockaddr*)addr;

//     *res=ai;
//     fprintf(stderr,"[proxy] DNS intercepted: %s\n",node);

//     in_hook=0;
//     return 0;
// }

/* ------------------ socket hook ------------------ */
int socket(int domain, int type, int protocol) {
    int fd = real_socket(domain, type, protocol);
    if (fd >= 0 && fd < MAX_SOCKS) {
        if (type == SOCK_STREAM)
            sock_table[fd].type = SOCK_TCP;
        else if (type == SOCK_DGRAM)
            sock_table[fd].type = SOCK_UDP;
    }
    return fd;
}

/* ------------------ sendto hook ------------------ */
ssize_t sendto(int sockfd, const void *buf, size_t len, int flags, const struct sockaddr *dest_addr, socklen_t addrlen) {
    if (sockfd >= 0 && sockfd < MAX_SOCKS && sock_table[sockfd].type == SOCK_UDP) {
        // Handle UDP relay logic here
        unsigned char packet[65536];
        packet[0] = 0x00;
        packet[1] = 0x00;
        packet[2] = 0x00;
        packet[3] = 0x01; // IPv4
        memcpy(packet + 4, &((struct sockaddr_in*)dest_addr)->sin_addr.s_addr, 4);
        memcpy(packet + 8, &((struct sockaddr_in*)dest_addr)->sin_port, 2);
        memcpy(packet + 10, buf, len);

        fprintf(stderr,"[proxy] UDP sendto intercepted\n");
        return real_sendto(sockfd, packet, len + 10, flags, (struct sockaddr*)&sock_table[sockfd].udp_relay_addr, sizeof(struct sockaddr_in));
    }
    return real_sendto(sockfd, buf, len, flags, dest_addr, addrlen);
}

/* ------------------ recvfrom hook ------------------ */
ssize_t recvfrom(int sockfd, void *buf, size_t len, int flags, struct sockaddr *src_addr, socklen_t *addrlen) {
    if (sockfd >= 0 && sockfd < MAX_SOCKS && sock_table[sockfd].type == SOCK_UDP) {
        unsigned char packet[65536];
        ssize_t n = real_recvfrom(sockfd, packet, sizeof(packet), flags, NULL, NULL);
        if (n > 10 && packet[0] == 0x00 && packet[1] == 0x00 && packet[2] == 0x00 && packet[3] == 0x01) {
            struct sockaddr_in *src = (struct sockaddr_in*)src_addr;
            memcpy(&src->sin_addr.s_addr, packet + 4, 4);
            memcpy(&src->sin_port, packet + 8, 2);
            *addrlen = sizeof(struct sockaddr_in);
            fprintf(stderr,"[proxy] UDP recvfrom intercepted\n");
            return n - 10;
        }
        return n;
    }
    return real_recvfrom(sockfd, buf, len, flags, src_addr, addrlen);
}