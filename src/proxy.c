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

/* ================= CONFIG ================= */
static const char *socks5_host = "192.168.137.170";
static int socks5_port = 10808;
static const char *socks5_user = NULL;
static const char *socks5_pass = NULL;

/* ================= HOOK GUARD ================= */
__thread int in_hook = 0;

/* ================= REAL FUNCS ================= */
static int (*real_socket)(int,int,int);
static int (*real_connect)(int,const struct sockaddr*,socklen_t);
static ssize_t (*real_sendto)(int,const void*,size_t,int,const struct sockaddr*,socklen_t);
static ssize_t (*real_recvfrom)(int,void*,size_t,int,struct sockaddr*,socklen_t*);

/* ================= SOCKET TABLE ================= */
typedef enum { SOCK_NONE=0, SOCK_TCP, SOCK_UDP } sock_type_t;

typedef struct {
    sock_type_t type;
    int udp_associated;
    int udp_fd;
    struct sockaddr_in relay_addr;
} sock_info_t;

static sock_info_t sock_table[MAX_SOCKS];

/* ================= UTILS ================= */
static int read_full(int fd, void *buf, size_t len) {
    size_t total=0;
    while(total<len){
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

/* ================= INIT ================= */
__attribute__((constructor))
static void init(void){
    real_socket = dlsym(RTLD_NEXT,"socket");
    real_connect = dlsym(RTLD_NEXT,"connect");
    real_sendto = dlsym(RTLD_NEXT,"sendto");
    real_recvfrom = dlsym(RTLD_NEXT,"recvfrom");

    memset(sock_table,0,sizeof(sock_table));
    fprintf(stderr,"[proxy] FULL SOCKS5 loaded\n");
}

/* ================= SOCKS5 HANDSHAKE ================= */
static int socks5_auth(int fd){
    unsigned char buf[512];

    if(socks5_user && socks5_pass){
        buf[0]=0x05; buf[1]=0x02; buf[2]=0x00; buf[3]=0x02;
        if(write_full(fd,buf,4)<0) return -1;
        if(read_full(fd,buf,2)<0) return -1;

        if(buf[1]==0x02){
            int ulen=strlen(socks5_user);
            int plen=strlen(socks5_pass);
            buf[0]=0x01; buf[1]=ulen;
            memcpy(buf+2,socks5_user,ulen);
            buf[2+ulen]=plen;
            memcpy(buf+3+ulen,socks5_pass,plen);
            if(write_full(fd,buf,3+ulen+plen)<0) return -1;
            if(read_full(fd,buf,2)<0) return -1;
            if(buf[1]!=0x00) return -1;
        }
    }else{
        buf[0]=0x05; buf[1]=0x01; buf[2]=0x00;
        if(write_full(fd,buf,3)<0) return -1;
        if(read_full(fd,buf,2)<0) return -1;
        if(buf[1]!=0x00) return -1;
    }
    return 0;
}

/* ================= TCP CONNECT ================= */
static int socks5_tcp_connect(int fd, struct sockaddr_in *target){
    unsigned char buf[512];

    if(socks5_auth(fd)<0) return -1;

    buf[0]=0x05; buf[1]=0x01; buf[2]=0x00; buf[3]=0x01;
    memcpy(buf+4,&target->sin_addr.s_addr,4);
    memcpy(buf+8,&target->sin_port,2);

    if(write_full(fd,buf,10)<0) return -1;
    if(read_full(fd,buf,4)<0) return -1;
    if(buf[1]!=0x00) return -1;

    int len = (buf[3]==0x01)?4:(buf[3]==0x04?16:0);
    if(buf[3]==0x03){
        if(read_full(fd,buf+4,1)<0) return -1;
        len=buf[4];
    }
    if(read_full(fd,buf+4+(buf[3]==0x03?1:0),len+2)<0) return -1;

    return 0;
}

/* ================= UDP ASSOCIATE ================= */
static int socks5_udp_associate(int fd, struct sockaddr_in *relay){
    unsigned char buf[512];

    if(socks5_auth(fd)<0) return -1;

    buf[0]=0x05; buf[1]=0x03; buf[2]=0x00; buf[3]=0x01;
    memset(buf+4,0,6);

    if(write_full(fd,buf,10)<0) return -1;
    if(read_full(fd,buf,4)<0) return -1;
    if(buf[1]!=0x00) return -1;

    if(buf[3]!=0x01) return -1;

    memcpy(&relay->sin_addr.s_addr,buf+4,4);
    memcpy(&relay->sin_port,buf+8,2);
    fprintf(stderr,"[proxy] UDP relay at %s:%d\n",
            inet_ntoa(relay->sin_addr),ntohs(relay->sin_port));
    relay->sin_family = AF_INET;

    return 0;
}

/* ================= SOCKET HOOK ================= */
int socket(int domain,int type,int protocol){
    int fd = real_socket(domain,type,protocol);
    if(fd>=0 && fd<MAX_SOCKS){
        if(type==SOCK_STREAM) sock_table[fd].type=SOCK_TCP;
        if(type==SOCK_DGRAM) sock_table[fd].type=SOCK_UDP;
    }
    return fd;
}

/* ================= CONNECT HOOK ================= */
int connect(int sockfd,const struct sockaddr *addr,socklen_t len){
    if(in_hook) return real_connect(sockfd,addr,len);
    in_hook=1;

    if(sockfd>=MAX_SOCKS){
        in_hook=0;
        return real_connect(sockfd,addr,len);
    }

    if(sock_table[sockfd].type==SOCK_TCP){
        struct sockaddr_in *orig=(struct sockaddr_in*)addr;

        int proxy_fd = real_socket(AF_INET,SOCK_STREAM,0);

        struct sockaddr_in proxy;
        proxy.sin_family=AF_INET;
        proxy.sin_port=htons(socks5_port);
        inet_pton(AF_INET,socks5_host,&proxy.sin_addr);

        if(real_connect(proxy_fd,(struct sockaddr*)&proxy,sizeof(proxy))<0)
            goto fail;

        if(socks5_tcp_connect(proxy_fd,orig)<0)
            goto fail;

        dup2(proxy_fd,sockfd);
        close(proxy_fd);

        in_hook=0;
        return 0;
    }
    else if(sock_table[sockfd].type==SOCK_UDP){
        // UDP connect is just a local thing, we don't actually connect to proxy here
    }

    in_hook=0;
    return real_connect(sockfd,addr,len);

fail:
    in_hook=0;
    errno=ECONNREFUSED;
    return -1;
}

/* ================= UDP SEND ================= */
ssize_t sendto(int sockfd,const void *buf,size_t len,int flags,
               const struct sockaddr *dest,socklen_t destlen){
    fprintf(stderr,"[proxy] sendto called on sockfd=%d\n",sockfd);
    if(sockfd>=MAX_SOCKS || sock_table[sockfd].type!=SOCK_UDP)
        return real_sendto(sockfd,buf,len,flags,dest,destlen);

    sock_info_t *s=&sock_table[sockfd];

    if(!s->udp_associated){
        int ctrl = real_socket(AF_INET,SOCK_STREAM,0);

        struct sockaddr_in proxy;
        proxy.sin_family=AF_INET;
        proxy.sin_port=htons(socks5_port);
        inet_pton(AF_INET,socks5_host,&proxy.sin_addr);

        if(real_connect(ctrl,(struct sockaddr*)&proxy,sizeof(proxy))<0)
            return -1;

        if(socks5_udp_associate(ctrl,&s->relay_addr)<0)
            return -1;

        s->udp_associated=1;
        close(ctrl);
    }

    unsigned char packet[65536];
    packet[0]=0; packet[1]=0; packet[2]=0;
    packet[3]=0x01;

    struct sockaddr_in *d=(struct sockaddr_in*)dest;
    memcpy(packet+4,&d->sin_addr.s_addr,4);
    memcpy(packet+8,&d->sin_port,2);
    memcpy(packet+10,buf,len);

    return real_sendto(sockfd,packet,len+10,flags,
                       (struct sockaddr*)&s->relay_addr,
                       sizeof(struct sockaddr_in));
}

/* ================= UDP RECV ================= */
ssize_t recvfrom(int sockfd,void *buf,size_t len,int flags,
                 struct sockaddr *src,socklen_t *srclen){

    if(sockfd>=MAX_SOCKS || sock_table[sockfd].type!=SOCK_UDP)
        return real_recvfrom(sockfd,buf,len,flags,src,srclen);

    unsigned char packet[65536];
    ssize_t n = real_recvfrom(sockfd,packet,sizeof(packet),flags,src,srclen);
    if(n<10) return n;

    memmove(buf,packet+10,n-10);
    return n-10;
}