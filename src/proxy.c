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
#include <ctype.h>

#define MAX_SOCKS 4096
#define CONFIG_FILE "proxytool4.conf"

/* ================= CONFIG ================= */
static char socks5_host[256] = "127.0.0.1";   // default fallback
static int socks5_port = 10808;
static char socks5_user[256] = "";            // optional username
static char socks5_pass[256] = "";            // optional password
static int debug = 0;                         // debug logging enabled

/* ================= HOOK GUARD ================= */
__thread int in_hook = 0;

/* ================= REAL FUNCS ================= */
static int (*real_socket)(int,int,int);
static int (*real_connect)(int,const struct sockaddr*,socklen_t);
static ssize_t (*real_sendto)(int,const void*,size_t,int,const struct sockaddr*,socklen_t);
static ssize_t (*real_recvfrom)(int,void*,size_t,int,struct sockaddr*,socklen_t*);
static ssize_t (*real_sendmsg)(int,const struct msghdr*,int);
static ssize_t (*real_recvmsg)(int,struct msghdr*,int);
static int (*real_sendmmsg)(int,struct mmsghdr*,unsigned int,int);
static int (*real_recvmmsg)(int,struct mmsghdr*,unsigned int,int,struct timespec*);

/* ================= SOCKET TABLE ================= */
typedef enum { SOCK_NONE=0, SOCK_TCP, SOCK_UDP } sock_type_t;

typedef struct {
    int app_fd;
    int relay_fd;
    sock_type_t type;
    int udp_associated;
    int is_proxy_fd;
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

/* ================= CONFIG PARSING ================= */
static void trim_whitespace(char *str) {
    char *start = str;
    while(isspace((unsigned char)*start)) start++;
    char *end = start + strlen(start) - 1;
    while(end > start && isspace((unsigned char)*end)) end--;
    *(end+1) = '\0';
    memmove(str, start, end-start+2);
}

static int parse_config(void) {
    FILE *fp = fopen(CONFIG_FILE, "r");
    if (!fp) {
        // Config file missing – use defaults
        fprintf(stderr, "[proxy] config file '%s' not found, using defaults\n", CONFIG_FILE);
        return 0;
    }
    fprintf(stderr, "[proxy] loading config from '%s'\n", CONFIG_FILE);

    char line[512];
    while (fgets(line, sizeof(line), fp)) {
        // Skip comments and empty lines
        char *p = line;
        while(isspace((unsigned char)*p)) p++;
        if (*p == '#' || *p == '\0') continue;

        // Find '='
        char *eq = strchr(p, '=');
        if (!eq) continue;

        *eq = '\0';
        char *key = p;
        char *value = eq + 1;

        trim_whitespace(key);
        trim_whitespace(value);

        if (strcmp(key, "socks5_server") == 0) {
            // Parse host:port
            char *colon = strchr(value, ':');
            if (!colon) {
                fprintf(stderr, "[proxy] invalid socks5_server format: %s\n", value);
                continue;
            }
            *colon = '\0';
            strncpy(socks5_host, value, sizeof(socks5_host)-1);
            socks5_host[sizeof(socks5_host)-1] = '\0';
            socks5_port = atoi(colon+1);
            if (socks5_port <= 0 || socks5_port > 65535) socks5_port = 10808;
        } else if (strcmp(key, "debug") == 0) {
            if (strcmp(value, "yes") == 0 || strcmp(value, "true") == 0 ||
                strcmp(value, "1") == 0) {
                debug = 1;
            } else {
                debug = 0;
            }
        }
        else if (strcmp(key, "socks5_user") == 0) {
            strncpy(socks5_user, value, sizeof(socks5_user)-1);
            socks5_user[sizeof(socks5_user)-1] = '\0';
        } else if (strcmp(key, "socks5_pass") == 0) {
            strncpy(socks5_pass, value, sizeof(socks5_pass)-1);
            socks5_pass[sizeof(socks5_pass)-1] = '\0';
        }
    }
    fclose(fp);
    return 0;
}

/* ================= INIT ================= */
__attribute__((constructor))
static void init(void){
    parse_config();

    real_socket = dlsym(RTLD_NEXT,"socket");
    real_connect = dlsym(RTLD_NEXT,"connect");
    real_sendto = dlsym(RTLD_NEXT,"sendto");
    real_recvfrom = dlsym(RTLD_NEXT,"recvfrom");
    real_sendmsg = dlsym(RTLD_NEXT, "sendmsg");
    real_recvmsg = dlsym(RTLD_NEXT, "recvmsg");
    real_recvmmsg = dlsym(RTLD_NEXT, "recvmmsg");
    real_sendmmsg = dlsym(RTLD_NEXT, "sendmmsg");

    memset(sock_table,0,sizeof(sock_table));
    fprintf(stderr,"[proxy] SOCKS5 loaded %s:%d\n",socks5_host,socks5_port);
}

/* ================= SOCKS5 HANDSHAKE ================= */
static int socks5_auth(int fd){
    unsigned char buf[512];

    if(socks5_user[0] && socks5_pass[0]){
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
    unsigned char send_buf[512];
    unsigned char recv_buf[512];

    if(socks5_auth(fd)<0) return -1;

    send_buf[0]=0x05; send_buf[1]=0x03; send_buf[2]=0x00; send_buf[3]=0x01;
    memset(send_buf+4,0,6);

    if(write_full(fd,send_buf,10)<0) return -1;
    if(read_full(fd,recv_buf,10)<0) return -1;
    if(recv_buf[1]!=0x00) {
        fprintf(stderr, "[proxy] UDP associate failed with code %d\n", recv_buf[1]);
        return -1;
    }

    if(recv_buf[3]!=0x01) return -1;
    memcpy(&relay->sin_addr.s_addr,recv_buf+4,4);
    memcpy(&relay->sin_port,recv_buf+8,2);
    if(debug) fprintf(stderr,"[proxy] UDP relay at %s:%d\n",
            inet_ntoa(relay->sin_addr),ntohs(relay->sin_port));
    relay->sin_family = AF_INET;

    return 0;
}

/* ================= Get UDP Relay fd ============*/
int socks5_get_udp_relay(sock_info_t *s)
{
    int ctrl = real_socket(AF_INET,SOCK_STREAM,0);

    struct sockaddr_in proxy;
    proxy.sin_family=AF_INET;
    proxy.sin_port=htons(socks5_port);
    inet_pton(AF_INET,socks5_host,&proxy.sin_addr);

    if(real_connect(ctrl,(struct sockaddr*)&proxy,sizeof(proxy))<0)
    {
        fprintf(stderr, "[proxy] failed to connect to proxy for UDP associate\n");
        return -1;
    }
    sock_table[ctrl].is_proxy_fd = 1;   // Mark this socket as a proxy control socket

    if(socks5_udp_associate(ctrl,&s->relay_addr)<0)
    {
        fprintf(stderr, "[proxy] UDP associate failed during sendto\n");
        close(ctrl);
        return -1;
    }

    s->relay_fd = real_socket(AF_INET,SOCK_DGRAM,0);
    if(s->relay_fd < 0) {
        fprintf(stderr, "[proxy] failed to create UDP socket for relay\n");
        close(ctrl);
        return -1;
    }
    //Get a local bind to an ephemeral port
    struct sockaddr_in local;
    socklen_t local_len = sizeof(local);

    if (getsockname(ctrl, (struct sockaddr*)&local, &local_len) < 0) {
        fprintf(stderr, "[proxy] failed to get local address of UDP relay socket\n");
        close(s->relay_fd);
        close(ctrl);
        return -1;
    }
    
    if (bind(s->relay_fd, (struct sockaddr*)&local, sizeof(local)) < 0) {
        fprintf(stderr, "[proxy] failed to bind UDP relay socket\n");
        close(s->relay_fd);
        close(ctrl);
        return -1;
    }
    
    if(debug) fprintf(stderr,"[proxy] local UDP relay socket bound to %s:%d\n",
            inet_ntoa(local.sin_addr), ntohs(local.sin_port));  

    s->udp_associated=1;
    close(ctrl);

    return 0;
}

/* ================= SOCKET HOOK ================= */
int socket(int domain,int type,int protocol){
    int fd = real_socket(domain,type,protocol);
    if(fd>=0 && fd<MAX_SOCKS){
        sock_table[fd].app_fd = fd;
        sock_table[fd].type = (type==SOCK_STREAM)?SOCK_TCP:((type==SOCK_DGRAM)?SOCK_UDP:SOCK_NONE);
        sock_table[fd].udp_associated = 0;
    }
    return fd;
}

/* ================= CONNECT HOOK ================= */
int connect(int sockfd,const struct sockaddr *addr,socklen_t len){
    if(in_hook || sock_table[sockfd].is_proxy_fd) return real_connect(sockfd,addr,len);
    else {
        fprintf(stderr,"[proxy] connect called on sockfd=%d\n",sockfd);
        struct sockaddr_in *sin = (struct sockaddr_in*)addr;
        fprintf(stderr,"[proxy] target address: %s:%d\n",inet_ntoa(sin->sin_addr),ntohs(sin->sin_port));
    }
    in_hook=1;

    if(sockfd>=MAX_SOCKS){
        in_hook=0;
        return real_connect(sockfd,addr,len);
    }

    if(sock_table[sockfd].type==SOCK_TCP){
        struct sockaddr_in *orig=(struct sockaddr_in*)addr;

        int proxy_fd = real_socket(AF_INET,SOCK_STREAM,0);
        if(debug == 2) fprintf(stderr,"[proxy] created proxy socket fd=%d\n",proxy_fd);
        sock_table[proxy_fd].is_proxy_fd = 1;   // Make sure we don't hook this socket again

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
        fprintf(stderr,"[proxy] UDP connect on sockfd=%d, will trigger UDP associate on first sendto/sendmsg\n",sockfd);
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
        if (socks5_get_udp_relay(s) < 0) {
            fprintf(stderr, "[proxy] failed to set up UDP relay for sockfd=%d\n", sockfd);
            return -1;
        }
    }

    unsigned char packet[65536];
    packet[0]=0; packet[1]=0; packet[2]=0;
    packet[3]=0x01;

    struct sockaddr_in *d=(struct sockaddr_in*)dest;
    memcpy(packet+4,&d->sin_addr.s_addr,4);
    memcpy(packet+8,&d->sin_port,2);
    memcpy(packet+10,buf,len);

    return real_sendto(s->relay_fd,packet,len+10,flags,
                       (struct sockaddr*)&s->relay_addr,
                       sizeof(struct sockaddr_in));
}

/* ================= UDP RECV ================= */
ssize_t recvfrom(int sockfd,void *buf,size_t len,int flags,
                 struct sockaddr *src,socklen_t *srclen){
    fprintf(stderr,"[proxy] recvfrom called on sockfd=%d\n",sockfd);
    if(sockfd>=MAX_SOCKS || sock_table[sockfd].type!=SOCK_UDP)
        return real_recvfrom(sockfd,buf,len,flags,src,srclen);

    unsigned char packet[65536];
    sock_info_t *s=&sock_table[sockfd];

    if (!s->udp_associated) {
        if (socks5_get_udp_relay(s) < 0) {
            fprintf(stderr, "[proxy] failed to set up UDP relay for sockfd=%d\n", sockfd);
            return -1;
        }
    }

    ssize_t n = real_recvfrom(s->relay_fd,packet,sizeof(packet),flags,src,srclen);
    if(n<10) return n;

    //parse SOCKS UDP header
    int atyp=packet[3];
    int offset=4;
    if (atyp==0x01){ // IPv4
        memcpy(&((struct sockaddr_in*)src)->sin_addr.s_addr,packet+4,4);
        memcpy(&((struct sockaddr_in*)src)->sin_port,packet+8,2);
        ((struct sockaddr_in*)src)->sin_family=AF_INET;
        offset+=4;
    }
    else if(atyp==0x03){ // DOMAIN
        int len=packet[4];
        offset+=1+len;
        // ⚠️ cannot restore IP → leave src unchanged
    }
    else if(atyp==0x04){ // IPv6
        offset+=16;
    }
    else{
        errno=EINVAL;
        return -1;
    }
    offset+=2; // skip port
    if(offset>n){
        errno=EINVAL;
        return -1;
    }
    size_t payload_len=n-offset;
    memcpy(buf,packet+offset,payload_len);

    return payload_len;
}

/* ================= UDP SENDMSG ================= */
ssize_t sendmsg(int sockfd, const struct msghdr *msg, int flags) {
    fprintf(stderr,"[proxy] sendmsg called on sockfd=%d\n",sockfd);
    if (sockfd >= MAX_SOCKS || sock_table[sockfd].type != SOCK_UDP)
        return real_sendmsg(sockfd, msg, flags);

    if (!msg->msg_name || msg->msg_iovlen != 1)
        return real_sendmsg(sockfd, msg, flags);

    sock_info_t *s = &sock_table[sockfd];

    if (!s->udp_associated) {
        if (socks5_get_udp_relay(s) < 0) {
            fprintf(stderr, "[proxy] failed to set up UDP relay for sockfd=%d\n", sockfd);
            return -1;
        }
    }

    struct sockaddr_in *dest = (struct sockaddr_in*)msg->msg_name;

    unsigned char packet[65536];

    packet[0]=0x00; packet[1]=0x00; packet[2]=0x00;
    packet[3]=0x01; // IPv4

    memcpy(packet+4, &dest->sin_addr.s_addr, 4);
    memcpy(packet+8, &dest->sin_port, 2);

    size_t data_len = msg->msg_iov[0].iov_len;
    memcpy(packet+10, msg->msg_iov[0].iov_base, data_len);

    return real_sendto(s->relay_fd, packet, data_len+10, flags,
                       (struct sockaddr*)&s->relay_addr,
                       sizeof(struct sockaddr_in));
}

/* ================= UDP RECVMSG ================= */
ssize_t recvmsg(int sockfd, struct msghdr *msg, int flags) {
    fprintf(stderr,"[proxy] recvmsg called on sockfd=%d\n",sockfd);
    sock_info_t *s = &sock_table[sockfd];
    if (sockfd >= MAX_SOCKS || s->type != SOCK_UDP)
        return real_recvmsg(sockfd, msg, flags);

    unsigned char packet[65536];

    struct iovec iov;
    iov.iov_base = packet;
    iov.iov_len = sizeof(packet);

    struct msghdr tmp = *msg;
    tmp.msg_iov = &iov;
    tmp.msg_iovlen = 1;

    if (!s->udp_associated) {
        if (socks5_get_udp_relay(s) < 0) {
            fprintf(stderr, "[proxy] failed to set up UDP relay for sockfd=%d\n", sockfd);
            return -1;
        }
    }

    fprintf(stderr,"[proxy] recvmsg using relay_fd=%d, %s:%d\n", s->relay_fd, s->relay_addr.sin_addr.s_addr ? inet_ntoa(s->relay_addr.sin_addr) : "N/A", ntohs(s->relay_addr.sin_port));
    ssize_t n = real_recvmsg(s->relay_fd, &tmp, flags);
    if (n < 4) return n;

    unsigned char *p = packet;
    int atyp = p[3];
    int offset = 4;

    struct sockaddr_in *src_in = (struct sockaddr_in*)msg->msg_name;
    if (atyp == 0x01) { // IPv4
        memcpy(&src_in->sin_addr.s_addr, p+4, 4);
        memcpy(&src_in->sin_port, p+8, 2);
        src_in->sin_family = AF_INET;
        offset += 4;

    } else if (atyp == 0x03) { // DOMAIN
        int len = p[4];
        offset += 1 + len;
        // ⚠️ cannot restore IP → leave src unchanged

    } else if (atyp == 0x04) { // IPv6
        offset += 16;
    } else {
        return -1;
    }

    offset += 2; // skip port
    if (offset > n) return -1;

    size_t payload_len = n - offset;
    fprintf(stderr,"[proxy] recvmsg payload_len=%zu\n", payload_len);
    for (int i=0; i<10 && i<(int)(offset+payload_len); i++) {
        fprintf(stderr, "%02x ", p[i]);
    }
    fprintf(stderr, "\n");
    memcpy(msg->msg_iov[0].iov_base, p + offset, payload_len);

    return payload_len;
}


int sendmmsg(int sockfd, struct mmsghdr *msgvec, unsigned int vlen, int flags) {
    fprintf(stderr,"[proxy] sendmmsg called on sockfd=%d\n",sockfd);
    if (sockfd >= MAX_SOCKS || sock_table[sockfd].type != SOCK_UDP)
        return real_sendmmsg(sockfd, msgvec, vlen, flags);

    // For simplicity, we can just loop over msgvec and call our sendmsg hook
    size_t sent = 0;
    for (unsigned int i = 0; i < vlen; i++) {
        ssize_t n = sendmsg(sockfd, &msgvec[i].msg_hdr, flags);
        if (n < 0) break;
        msgvec[i].msg_len = n;
        sent++;
    }
    return sent;
}

int recvmmsg(int sockfd, struct mmsghdr *msgvec, unsigned int vlen, int flags, struct timespec *timeout) {
    fprintf(stderr,"[proxy] recvmmsg called on sockfd=%d\n",sockfd);
    if (sockfd >= MAX_SOCKS || sock_table[sockfd].type != SOCK_UDP)
        return real_recvmmsg(sockfd, msgvec, vlen, flags, timeout);

    // For simplicity, we can just loop over msgvec and call our recvmsg hook
    size_t received = 0;
    for (unsigned int i = 0; i < vlen; i++) {
        ssize_t n = recvmsg(sockfd, &msgvec[i].msg_hdr, flags);
        if (n < 0) break;
        msgvec[i].msg_len = n;
        received++;
    }
    return received;
}