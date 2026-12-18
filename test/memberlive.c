/* Test-only process harness. One launch per external meter group.
   No child changes group, accepts test entropy or reports a secret.
   Only an observed bind collision returns 75 for a fresh launch. */
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "barterd/member.h"
#include "barterd/member_data.h"

#define TINY "test/bristol/tiny.txt"
#define SMALL "test/bristol/small.txt"
#define SELF "build/memberlive"
#define BOUND 512
typedef struct {
  int fd;
  size_t len;
  char bytes[BOUND];
} Capture;
typedef struct {
  pid_t pid;
  int status;
  Capture out,err;
} Child;

static int shut(int *f) {
  int fd=*f;
  *f=-1;
  return fd<0 || !close(fd);
}
static int exact(int fd,unsigned char *b,size_t n,int sending) {
  while(n) {
    ssize_t k=sending?write(fd,b,n):read(fd,b,n);
    if(k<0 && errno==EINTR) continue;
    if(k<=0) return 0;
    n-=(size_t)k; b+=k;
  }
  return 1;
}
static int format(char *buf,size_t len,unsigned i,unsigned n) {
  /* Tiny profile. 15 setup/OT/triple frames. Three cut openings,
     24 sacrifice and eight combine. Packed words 3 + 24*5 + 8. */
  unsigned frames=50+41*(n+1);
  unsigned words=60+2*(18944+35840)+2*(16384+8+200)+39+129*131+
                 (n+1)*(64+4*n+131);
  unsigned total=(n-1)*(84*frames+4*words);
  return snprintf(buf,len,"pool %u/%u masks=21 triples=15 frames=%u bytes=%u\n",
                  i,n,frames,total);
}
static int worker(int argc,char **argv) {
  MbArgs a={0};
  MbResult r;
  Member *m;
  int collision=0,pass=0;
  int settle=!strcmp(argv[1],"settle");
  int complete=settle || !strcmp(argv[1],"complete");
  char line[256];
  unsigned char b[48];
  if(argc!=6 || getpgrp()!=getppid() || getpid()==getpgrp()) return 2;
  a.me=(unsigned)atoi(argv[2]); a.n=(unsigned)atoi(argv[3]);
  if(a.n<2 || a.n>4 || a.me>=a.n) return 2;
  a.public_path=argv[4]; a.circ=TINY;
  a.priv=3; a.export_fd=-1; a.timeout=180000; a.limit=WASM_STEP_LIMIT_DEFAULT;
  a.module[0]="build/wrk.wasm"; a.module[1]="build/wrkon.wasm";
  if(settle) {
    a.module[2]="build/wrkfill.wasm";
    a.circ=SMALL; a.pf=1;
  }
  /* Fixed test launch metadata, public sid and ports only. */
  if(strlen(argv[5])!=96) return 2;
  for(unsigned j=0;j<48;j++) {
    unsigned x;
    if(sscanf(argv[5]+2*j,"%2x",&x)!=1) return 2;
    b[j]=(unsigned char)x;
  }
  memcpy(a.sid,b,32);
  for(unsigned j=0;j<a.n;j++) a.port[j]=mb_get(b+32+4*j);
  m=mb_start(&a,&r);
  if(m) {
    if(mb_prepare(m) && mb_mesh(m) && mb_preprocess(m)) {
      unsigned stride=1+8*(a.n-1);
      unsigned rows=settle?21+4*159:66;
      /* Small has 5 COT batches, 12 triple chunks and 38 openings.
         In both profiles six additional casts are commitment phases. */
      unsigned first=settle?71+44*(a.n+1):50+41*(a.n+1);
      pass=m->pool_words==rows*stride && m->pool && !m->ready && !m->collected &&
           !m->committed && m->revealed==7 && m->opened==(int)(17*((1u<<a.n)-1));
      for(unsigned j=0;pass && j<rows;j++) pass=m->pool[stride*j]<=1;
      for(unsigned j=0;pass && j<a.n;j++) if(j!=a.me)
        pass=m->link[j].sent==first && m->link[j].received==first;
      if(complete) {
        /* Four more openings, one table chunk, inputs, result, PK,
           ATT, optional FILL, DONE, and one directed ZS per pair. */
        unsigned frames=first+4+(12u+settle)*(a.n+1);
        if(!pass) mb_fail(m,CHECK);
        else if(!mb_finish(m)) mb_fail(m,ABI);
        else {
          if(!mb_completed(m) || m->vm[MB_WRK].instance ||
             m->collected!=2u+settle || (settle && (!mb_verified(m) ||
             m->res.outcome!=FILLED))) mb_fail(m,CHECK);
          for(unsigned j=0;j<a.n;j++) if(j!=a.me &&
             (m->link[j].sent!=frames+(j>a.me) ||
              m->link[j].received!=frames+(j<a.me))) mb_fail(m,CHECK);
        }
        return mb_publish(m,1,2,&r);
      }
      /* Drain for the isolated pool test only. */
      pass=pass && mb_deadline(m) && mb_terminal(m);
    }
    collision=m->bind_collision;
    mb_drop(m,&r);
  }
  if(r.why) {
    int k=mb_line(&r,line,sizeof line);
    if(k<=0 || !exact(2,(unsigned char *)line,(size_t)k,1)) return 3;
    return collision && r.why==LISTEN?75:mb_code(r.why);
  }
  if(!pass || r.sent!=r.received || r.sent>UINT_MAX) return 3;
  {
    int k=snprintf(line,sizeof line,"pool %u/%u masks=21 triples=15 frames=%u bytes=%u\n",
                   a.me,a.n,50+41*(a.n+1),(unsigned)r.sent);
    return k>0 && (size_t)k<sizeof line && exact(1,(unsigned char *)line,(size_t)k,1)?0:3;
  }
}

/* Independent file-order evaluation. Cross-check every 1-bit vector
   against decayTest, not against the member parser or a table of bits. */
static int oracle(unsigned input,unsigned bit) {
  FILE *f=fopen(TINY,"r");
  char line[128];
  uint64_t w[35]={0},want=0;
  int ok=f && fgets(line,sizeof line,f) && !strcmp(line,"29 35\n") &&
         fgets(line,sizeof line,f) && !strcmp(line,"6 1 1 1 1 1 1\n") &&
         fgets(line,sizeof line,f) && !strcmp(line,"1 1\n") &&
         fgets(line,sizeof line,f) && !strcmp(line,"\n");
  for(unsigned i=0;i<64;i++) {
    unsigned o=i&1,m=(i>>1)&1,wl=(i>>2)&1,s=(i>>3)&1,h=(i>>4)&1,so=i>>5;
    for(unsigned j=0;j<6;j++) if((i>>j)&1) w[j]|=UINT64_C(1)<<i;
    if(wl*o+h*so+s*m>=wl*so+h*m+s*so) want|=UINT64_C(1)<<i;
  }
  for(unsigned j=6;j<35 && ok;j++) {
    unsigned a,b,z;
    char op[5],end;
    ok=0;
    if(!fgets(line,sizeof line,f)) break;
    if(sscanf(line,"1 1 %u %u %4s%c",&a,&z,op,&end)==4 && end=='\n' &&
       z==j && a<j && !strcmp(op,"INV")) w[j]=~w[a];
    else if(sscanf(line,"2 1 %u %u %u %4s%c",&a,&b,&z,op,&end)==5 &&
            end=='\n' && z==j && a<j && b<j) {
      if(!strcmp(op,"AND")) w[j]=w[a]&w[b];
      else if(!strcmp(op,"XOR")) w[j]=w[a]^w[b];
      else break;
    } else break;
    ok=1;
  }
  if(ok) ok=fgetc(f)==EOF && !ferror(f) && w[34]==want &&
            input<64 && ((w[34]>>input)&1)==bit;
  return f && !fclose(f) && ok;
}
/* Independent file-order check of the public example. */
static int example(const unsigned *v) {
  unsigned w[446]={0},pos=0;
  FILE *f=fopen(SMALL,"r");
  char line[128];
  int ok=f && fgets(line,sizeof line,f) && !strcmp(line,"425 446\n") &&
         fgets(line,sizeof line,f) && !strcmp(line,"6 4 4 3 3 3 4\n") &&
         fgets(line,sizeof line,f) && !strcmp(line,"1 1\n") &&
         fgets(line,sizeof line,f) && !strcmp(line,"\n");
  for(unsigned i=0;i<6;i++)
    for(unsigned j=0;j<(i<2 || i==5?4u:3u);j++) w[pos++]=(v[i]>>j)&1;
  for(;pos<446 && ok;pos++) {
    unsigned x,y,z;
    char op[5],end;
    ok=0;
    if(!fgets(line,sizeof line,f)) break;
    if(sscanf(line,"1 1 %u %u %4s%c",&x,&z,op,&end)==4 && end=='\n' &&
       z==pos && x<pos && !strcmp(op,"INV")) w[z]=1-w[x];
    else if(sscanf(line,"2 1 %u %u %u %4s%c",&x,&y,&z,op,&end)==5 && end=='\n' &&
            z==pos && x<pos && y<pos) {
      if(!strcmp(op,"XOR")) w[z]=w[x]^w[y];
      else if(!strcmp(op,"AND")) w[z]=w[x]&w[y];
      else break;
    } else break;
    ok=1;
  }
  if(ok) ok=fgetc(f)==EOF && !ferror(f) && w[445]==1 &&
            v[2]*v[0]+v[4]*v[5]+v[3]*v[1]>=v[2]*v[5]+v[4]*v[1]+v[3]*v[5];
  return f && !fclose(f) && ok;
}
static int reserve(int *fds,unsigned n,unsigned char *meta) {
  for(unsigned i=0;i<n;i++) {
    unsigned base=0;
    for(unsigned j=0;j<n;j++) {
      struct sockaddr_in a={0};
      socklen_t len=sizeof a;
      int fd=socket(AF_INET,SOCK_STREAM,0);
      if(fd<0) return 2;
      fds[n*i+j]=fd;
      a.sin_family=AF_INET; a.sin_addr.s_addr=htonl(0x7f000001u);
      a.sin_port=htons((uint16_t)(base+j));
      if(bind(fd,(struct sockaddr *)&a,sizeof a)) return errno==EADDRINUSE?75:2;
      if(!j) {
        if(getsockname(fd,(struct sockaddr *)&a,&len)) return 2;
        base=ntohs(a.sin_port);
        if(!base || base>65536-n) return 2;
        mb_put(meta+32+4*i,base);
      }
    }
  }
  return 0;
}
/* G05. Keep only the public 16-word PKs. For each origin, compare
   two direct copies and one echo on each of six directed streams. */
typedef struct {
  unsigned char keys[3][64];
  unsigned count[3];
} Roster;
static int observe(Roster *r,unsigned origin,const unsigned char *key) {
  if(origin>=3 || r->count[origin]>=8) return 0;
  if(!r->count[origin]) memcpy(r->keys[origin],key,64);
  else if(memcmp(r->keys[origin],key,64)) return 0;
  r->count[origin]++;
  return 1;
}
static int unanimous(const Roster *r) {
  for(unsigned i=0;i<3;i++) {
    if(r->count[i]!=8) return 0;
    for(unsigned j=0;j<i;j++) if(!memcmp(r->keys[i],r->keys[j],64)) return 0;
  }
  return 1;
}
typedef struct {
  unsigned char buf[16384];
  size_t need,used,sent;
  unsigned round,left,pk,origin;
  int eof;
} Lane;
typedef struct {
  unsigned lo,hi,port,retries;
  uint64_t next;
  int listener,fd[2],pending;
  Lane lane[2];
} Bridge;
typedef struct {
  unsigned char map[48];
  Bridge edge[3];
  Roster roster;
} Watch;
static void init_watch(Watch *w) {
  for(unsigned k=0;k<3;k++) {
    Bridge *b=w->edge+k;
    b->listener=b->fd[0]=b->fd[1]=-1;
    b->lane[0].need=b->lane[1].need=84;
  }
}
static int end_watch(Watch *w) {
  int ok=1;
  for(unsigned k=0;k<3;k++) {
    Bridge *b=w->edge+k;
    if(!shut(&b->listener)) ok=0;
    for(unsigned i=0;i<2;i++) if(!shut(b->fd+i)) ok=0;
  }
  mb_wipe(w,sizeof *w);
  free(w);
  return ok;
}
/* Hold all real and relay ranges simultaneously until disjoint.
   Only the lower peer dials the relay. The upper still listens at
   its own base plus the index of the lower peer. */
static int bind_watch(Watch *w,const unsigned char *meta) {
  int fds[9];
  unsigned k=0;
  for(unsigned i=0;i<9;i++) fds[i]=-1;
  memcpy(w->map,meta,32);
  int rc=reserve(fds,3,w->map);
  if(!rc) for(unsigned hi=1;hi<3;hi++) for(unsigned lo=0;lo<hi;lo++) {
    Bridge *b=w->edge+k++;
    b->lo=lo; b->hi=hi; b->port=mb_get(meta+32+hi*4)+lo;
    b->listener=fds[3*hi+lo]; fds[3*hi+lo]=-1;
    if(fcntl(b->listener,F_SETFL,O_NONBLOCK) || listen(b->listener,3)) rc=2;
  }
  for(unsigned i=0;i<9;i++) if(!shut(fds+i)) rc=2;
  return rc;
}
static int fast_socket(int fd) {
  int yes=1;
  return !fcntl(fd,F_SETFL,O_NONBLOCK) &&
         !setsockopt(fd,IPPROTO_TCP,TCP_NODELAY,&yes,sizeof yes);
}
static int connected(Bridge *b,int error,uint64_t now) {
  b->pending=0;
  if(!error) return 1;
  if(error!=ECONNREFUSED || !shut(b->fd+1)) return 0;
  b->next=now+1000000ULL*(b->retries<4?20u<<b->retries:250u);
  if(b->retries<4) b->retries++;
  return 1;
}
static int watch_poll(Bridge *b,struct pollfd *p,uint64_t now) {
  p[0]=p[1]=(struct pollfd){-1,0,0};
  if(b->listener>=0) { p[0]=(struct pollfd){b->listener,POLLIN,0}; return 1; }
  if(b->fd[1]<0) {
    struct sockaddr_in a={0};
    if(now<b->next) return 1;
    b->fd[1]=socket(AF_INET,SOCK_STREAM,0);
    if(b->fd[1]<0 || !fast_socket(b->fd[1])) return 0;
    a.sin_family=AF_INET; a.sin_addr.s_addr=htonl(0x7f000001u);
    a.sin_port=htons((uint16_t)b->port);
    if(connect(b->fd[1],(struct sockaddr *)&a,sizeof a)) {
      if(errno!=EINPROGRESS) return connected(b,errno,now);
      b->pending=1;
    }
  }
  if(b->pending) { p[1]=(struct pollfd){b->fd[1],POLLOUT,0}; return 1; }
  for(unsigned i=0;i<2;i++) {
    const Lane *l=b->lane+i;
    if(l->eof) continue;
    if(l->used==l->need) p[1-i].events|=POLLOUT;
    else p[i].events|=POLLIN;
  }
  for(unsigned i=0;i<2;i++) if(p[i].events) p[i].fd=b->fd[i];
  return 1;
}
/* At 4/3, three parties exchange 71 direct frames and 44 casts
   through pools. Before PK come four direct openings, one ZS from
   low to high, and nine casts. Each cast includes three echoes.
   Index by the expected stream position, never by searching bytes. */
static int relay_header(Lane *l,unsigned from,unsigned to,const unsigned char *sid) {
  const unsigned char *h=l->buf;
  unsigned words=mb_get(h+80),first=71+44*4+4+(from<to)+9*4;
  if(l->round>=first+16 || words>65536 || mb_get(h)!=80+4*words ||
     memcmp(h+4,"BWM1",4) || mb_get(h+8)!=1 || memcmp(h+16,sid,32) ||
     mb_get(h+48)!=from || mb_get(h+52)!=to || mb_get(h+64)!=l->round ||
     (!words)!=(l->round==1)) return 0;
  l->pk=l->round>=first && l->round<first+4;
  if(!l->pk) return mb_get(h+68)!=262;
  l->origin=l->round==first?from:l->round-first-1;
  return words==16 && mb_get(h+12)==(l->round==first?4u:5u) &&
         mb_get(h+56)==l->origin && mb_get(h+60)==15 &&
         mb_get(h+68)==262 && !mb_get(h+72) && !mb_get(h+76);
}
/* Forward bounded chunks in both directions. Scrub each chunk as
   soon as forwarded. Do not retain payloads or print frame data. */
static int forward(Watch *w,Bridge *b,unsigned i,const struct pollfd *p) {
  Lane *l=b->lane+i;
  unsigned from=i?b->hi:b->lo,to=i?b->lo:b->hi;
  int sending=l->used==l->need;
  ssize_t n;
  if(l->eof) return 1;
  if(sending) {
    if(!(p[1-i].revents&(POLLOUT|POLLHUP|POLLERR))) return 1;
    n=write(b->fd[1-i],l->buf+l->sent,l->need-l->sent);
  } else {
    if(!(p[i].revents&(POLLIN|POLLHUP|POLLERR))) return 1;
    n=read(b->fd[i],l->buf+l->used,l->need-l->used);
  }
  if(n<0) return errno==EINTR || errno==EAGAIN || errno==EWOULDBLOCK;
  if(!n) {
    if(sending || l->used || l->left || l->round!=303u+(from<to) ||
       shutdown(b->fd[1-i],SHUT_WR)) return 0;
    l->eof=1;
    return 1;
  }
  if(!sending) {
    l->used+=(size_t)n;
    if(l->used!=l->need) return 1;
    if(!l->left) return relay_header(l,from,to,w->map);
    return !l->pk || (l->need==64 && observe(&w->roster,l->origin,l->buf));
  }
  l->sent+=(size_t)n;
  if(l->sent==l->need) {
    if(!l->left) l->left=4*mb_get(l->buf+80);
    else l->left-=(unsigned)l->need;
    mb_wipe(l->buf,l->need);
    l->used=l->sent=0;
    if(!l->left) { l->round++; l->need=84; }
    else l->need=l->left>sizeof l->buf?sizeof l->buf:l->left;
  }
  return 1;
}
static int child_io(Child *c,char *const args[],unsigned char *share,const char *record) {
  int p[6]={-1,-1,-1,-1,-1,-1},ok=0;
  long maxfd=sysconf(_SC_OPEN_MAX);
  if(maxfd<9 || maxfd>INT_MAX) return 0;
  if(pipe(p) || pipe(p+2) || pipe(p+4)) goto done;
  if(p[0]<3 || fcntl(p[2],F_SETFL,O_NONBLOCK) || fcntl(p[4],F_SETFL,O_NONBLOCK)) goto done;
  c->pid=fork();
  if(c->pid==0) {
    if(dup2(p[3],1)<0 || dup2(p[5],2)<0 || (share && dup2(p[0],3)<0)) _exit(126);
    if(close(0) && errno!=EBADF) _exit(126);
    if(open("/dev/null",O_RDONLY)!=0) _exit(126);
    for(int k=share?4:3;k<maxfd;k++) if(close(k) && errno!=EBADF) _exit(126);
    if(record && open(record,O_WRONLY|O_CREAT|O_EXCL,0600)!=4) _exit(126);
    execv(args[0],args);
    _exit(127);
  }
  if(c->pid<0) goto done;
  c->out.fd=p[2]; p[2]=-1;
  c->err.fd=p[4]; p[4]=-1;
  ok=!share || exact(p[1],share,16,1);
done:
  for(unsigned j=0;j<6;j++) if(!shut(p+j)) ok=0;
  return ok;
}
static int exec_child(Child *c,char *const args[],unsigned char *share) {
  return child_io(c,args,share,NULL);
}
static int start_child(Child *c,unsigned me,unsigned n,char *path,char *meta,
                       unsigned char *share,const char *role) {
  char id[4],count[4];
  char *args[]={SELF,(char *)role,id,count,path,meta,NULL};
  snprintf(id,sizeof id,"%u",me); snprintf(count,sizeof count,"%u",n);
  return exec_child(c,args,share);
}
/* The member inherits its own private pipe at 3, and only on
   explicit export a new restricted write-only regular file at 4. */
static int public_child(Child *c,unsigned me,unsigned n,char *path,char *sid,
                        unsigned char *meta,unsigned char *share,char **row,
                        int settle,const Watch *watch,const char *record) {
  char id[4],count[4],endpoint[4][32];
  char *args[36]={row[1],"member","--me",id,"--n",count,"--listen",endpoint[me],
    "--wrk",row[2],"--wrkon",row[3],"--circ",settle?SMALL:TINY,"--profile",settle?"4/3":"1/1",
    "--session",sid,"--public",path,"--private-fd","3","--timeout","180000"};
  unsigned k=24;
  snprintf(id,sizeof id,"%u",me);
  snprintf(count,sizeof count,"%u",n);
  for(unsigned i=0;i<n;i++) {
    unsigned port=mb_get((watch && i>me?watch->map:meta)+32+4*i);
    if(i==me) snprintf(endpoint[i],sizeof endpoint[i],"127.0.0.1:%u",port);
    else {
      snprintf(endpoint[i],sizeof endpoint[i],"%u=127.0.0.1:%u",i,port);
      args[k++]="--peer"; args[k++]=endpoint[i];
    }
  }
  if(settle) {
    args[k++]="--settle-s13b"; args[k++]=row[4];
    if(record) { args[k++]="--t4-record-fd"; args[k++]="4"; }
  } else if(n==3) {
    args[k++]="--stats";
    if(me==2) {
      struct timespec delay={3,0};
      if(nanosleep(&delay,NULL)) return 0;
    }
  }
  args[k]=NULL;
  return child_io(c,args,share,record);
}
static int spawn(Child *c,unsigned me,unsigned n,char *path,char *meta,unsigned char *share) {
  return start_child(c,me,n,path,meta,share,"worker");
}
static int drain(Capture *cap) {
  ssize_t n=read(cap->fd,cap->bytes+cap->len,BOUND-cap->len);
  if(n<0) return errno==EINTR || errno==EAGAIN || errno==EWOULDBLOCK;
  if(!n) return shut(&cap->fd);
  cap->len+=(size_t)n;
  return cap->len<BOUND;
}
static int watch_step(Watch *w,Bridge *b,struct pollfd *p,uint64_t now) {
  if((p[0].revents|p[1].revents)&POLLNVAL) return 0;
  if(b->listener>=0) {
    if(!p[0].revents) return 1;
    b->fd[0]=accept(b->listener,NULL,NULL);
    if(b->fd[0]<0) return errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR;
    return shut(&b->listener) && fast_socket(b->fd[0]);
  }
  if(b->pending) {
    int error=0;
    socklen_t len=sizeof error;
    if(!p[1].revents) return 1;
    return !getsockopt(b->fd[1],SOL_SOCKET,SO_ERROR,&error,&len) &&
           len==sizeof error && connected(b,error,now);
  }
  return b->fd[1]<0 || (forward(w,b,0,p) && forward(w,b,1,p));
}
static int watch_done(const Watch *w) {
  for(unsigned i=0;i<3;i++)
    if(!w->edge[i].lane[0].eof || !w->edge[i].lane[1].eof) return 0;
  return unanimous(&w->roster);
}
static int collect_watch(Child *c,unsigned n,uint64_t start,unsigned seconds,Watch *w) {
  struct pollfd f[14];
  Capture *cap[8];
  for(;;) {
    uint64_t now;
    unsigned k=0,alive=0;
    if(mb_system.stopped(NULL) || mb_system.now(NULL,&now)) return 0;
    if(now-start>=seconds*1000000000ULL) return -1;
    for(unsigned i=0;i<n;i++) {
      if(c[i].pid>0) {
        pid_t r=waitpid(c[i].pid,&c[i].status,WNOHANG);
        if(r<0 && errno!=EINTR) return 0;
        if(r>0) {
          c[i].pid=0;
          if(!WIFEXITED(c[i].status)) return 0;
        } else alive++;
      }
      if(c[i].out.fd>=0) cap[k++]=&c[i].out;
      if(c[i].err.fd>=0) cap[k++]=&c[i].err;
    }
    /* When all children are reaped, drain the bridge until it is quiet. */
    if(!k && !alive && (!w || watch_done(w))) return 1;
    for(unsigned j=0;j<k;j++) f[j]=(struct pollfd){cap[j]->fd,POLLIN,0};
    if(w) for(unsigned j=0;j<3;j++)
      if(!watch_poll(w->edge+j,f+k+2*j,now)) return 0;
    int ready=poll(f,k+(w?6:0),25);
    if(ready<0) {
      if(errno==EINTR) continue;
      return 0;
    }
    if(!ready && !k && !alive) return 0;
    for(unsigned j=0;j<k;j++) if(f[j].revents && !drain(cap[j])) return 0;
    if(w) for(unsigned j=0;j<3;j++)
      if(!watch_step(w,w->edge+j,f+k+2*j,now)) return 0;
  }
}
static int collect_until(Child *c,unsigned n,uint64_t start,unsigned seconds) {
  return collect_watch(c,n,start,seconds,NULL);
}
static int collect(Child *c,unsigned n,uint64_t start) {
  return collect_until(c,n,start,1150);
}
static int setup_error(const Child *c,const char *detail,unsigned peer) {
  char line[128];
  int k=snprintf(line,sizeof line,"member error reason=%s stage=0 peer=%u slot=0 tag=-\n",
                 detail,peer);
  return !c->out.len && k>0 && (size_t)k<sizeof line && c->err.len==(size_t)k &&
         !memcmp(c->err.bytes,line,(size_t)k);
}
static int assess(Child *c,unsigned n) {
  unsigned collision=0,refused=0,passed=0;
  if(n<2 || n>4) return 1;
  for(unsigned i=0;i<n;i++) {
    int rc;
    char line[256];
    int k=format(line,sizeof line,i,n);
    if(c[i].pid || c[i].out.fd!=-1 || c[i].err.fd!=-1 || !WIFEXITED(c[i].status)) return 1;
    rc=WEXITSTATUS(c[i].status);
    if(!rc && !c[i].err.len && k>0 && (size_t)k<sizeof line &&
       (size_t)k==c[i].out.len && !memcmp(line,c[i].out.bytes,(size_t)k)) {
      passed++;
    } else if(rc==75) {
      unsigned q=0;
      while(q<i && !setup_error(c+i,"bad_config detail=listen",q)) q++;
      if(q==i) return 1;
      collision|=1u<<i;
    } else if(rc==4) {
      unsigned q=i+1;
      while(q<n && !setup_error(c+i,"lost_link detail=refused",q)) q++;
      if(q==n) return 1;
      refused|=1u<<q;
    } else {
      return 1;
    }
  }
  /* A refused dial must target a member that observed EADDRINUSE.
     Never retry mixed success, timeout, or any later protocol fault. */
  if(passed==n) return 0;
  return !passed && collision && !(refused & ~collision)?75:1;
}
/* The gate can run in a checkout without a sibling tmp directory, so
   every temporary path is under TMPDIR, or /tmp when TMPDIR is empty. */
static const char *tmp_root(void) {
  const char *tmp=getenv("TMPDIR");
  return tmp && *tmp?tmp:"/tmp";
}
static int tmp_path(char *path,size_t cap,const char *name) {
  int n=snprintf(path,cap,"%s/%s",tmp_root(),name);
  return n>0 && (size_t)n<cap;
}
static int context_file(char path[1024]) {
  return tmp_path(path,1024,"bpc-XXXXXX")?mkstemp(path):-1;
}
static int finish_file(int *fd,int created,const char *path) {
  int ok=shut(fd);
  if(created && unlink(path)) ok=0;
  return ok;
}
/* Stop all remaining workers before waiting for any one of them.
   Run every cleanup step even if another one has already failed. */
static int finish_children(Child *c,unsigned n) {
  int ok=1;
  pid_t w;
  for(unsigned i=0;i<n;i++) if(c[i].pid>0) {
    if(kill(c[i].pid,SIGKILL) && errno!=ESRCH) ok=0;
  }
  for(unsigned i=0;i<n;i++) {
    if(c[i].pid>0) {
      do { w=waitpid(c[i].pid,NULL,0); } while(w<0 && errno==EINTR);
      if(w!=c[i].pid) ok=0;
      else c[i].pid=0;
    }
    if(!shut(&c[i].out.fd)) ok=0;
    if(!shut(&c[i].err.fd)) ok=0;
  }
  do { w=waitpid(-1,NULL,WNOHANG); } while(w<0 && errno==EINTR);
  return w==-1 && errno==ECHILD && ok;
}
static int signed_result(const Child *c,unsigned n,unsigned bit,int settle) {
  int failed=0;
  for(unsigned i=0;i<n;i++) {
    char line[128];
    int k=snprintf(line,sizeof line,
      "member ok me=%u n=%u profile=%s bit=%u signed=1 settle=%s\n",
      i,n,settle?"4/3":"1/1",bit,settle?"filled":"na");
    if(c[i].pid || c[i].out.fd!=-1 || c[i].err.fd!=-1 ||
       !WIFEXITED(c[i].status) || WEXITSTATUS(c[i].status) ||
       c[i].err.len || k<=0 || (size_t)k>=sizeof line || c[i].out.len!=(size_t)k ||
       memcmp(c[i].out.bytes,line,(size_t)k)) {
      fprintf(stderr,"signed member %u wait=%d out=%zu err=%zu\n",i,c[i].status,
              c[i].out.len,c[i].err.len);
      if(c[i].err.len==strlen("member error reason=host_halt detail=abi stage=9 peer=- slot=259 tag=-\n") &&
         !memcmp(c[i].err.bytes,"member error reason=host_halt detail=abi stage=9 peer=- slot=259 tag=-\n",
                 c[i].err.len)) fputs("no completion after final pool opening\n",stderr);
      failed=1;
    }
  }
  return failed;
}
static int public_result(const Child *c,unsigned n,unsigned bit) {
  unsigned long long sent=0,received=0;
  for(unsigned i=0;i<n;i++) {
    const Child *p=c+i;
    char line[160];
    int k=snprintf(line,sizeof line,
      "member ok me=%u n=%u profile=1/1 bit=%u signed=1 settle=na\n",i,n,bit);
    if(p->pid || p->out.fd!=-1 || p->err.fd!=-1 || !WIFEXITED(p->status) ||
       WEXITSTATUS(p->status) || k<=0 || (size_t)k>=sizeof line ||
       p->out.len!=(size_t)k || memcmp(p->out.bytes,line,(size_t)k) ||
       (n!=3 && p->err.len)) return 1;
    if(n==3) {
      const char *s=p->err.bytes;
      unsigned long long v[4];
      const char *prefix[]={"member stats calls="," steps="," sent="," received="};
      for(unsigned j=0;j<4;j++) {
        char *end;
        size_t len=strlen(prefix[j]);
        if(strncmp(s,prefix[j],len)) return 1;
        s+=len;
        if(*s<'1' || *s>'9') return 1;
        errno=0; v[j]=strtoull(s,&end,10);
        if(errno || !v[j]) return 1;
        s=end;
      }
      if(*s!='\n' || s+1!=p->err.bytes+p->err.len ||
         v[2]>ULLONG_MAX-sent || v[3]>ULLONG_MAX-received) return 1;
      sent+=v[2]; received+=v[3];
    }
  }
  return sent!=received;
}
/* Private to the caller. Retain one public triplet for the later
   V01 check only after all members and the reader have succeeded. */
typedef struct {
  char dir[1024],file[5][1024];
} Evidence;
static int evidence_start(Evidence *e) {
  const char *names[]={"record","second","third","context","members"};
  const char *dir=getenv("MEMBER_CAPTURE");
  if(!dir || !*dir || strlen(dir)>=sizeof e->dir) return 0;
  for(unsigned i=0;i<5;i++) {
    int n=snprintf(e->file[i],sizeof e->file[i],"%s/%s",dir,names[i]);
    if(n<=0 || (size_t)n>=sizeof e->file[i]) return 0;
  }
  /* Only a successful exclusive creation grants cleanup ownership. */
  if(mkdir(dir,0700)) return 0;
  memcpy(e->dir,dir,strlen(dir)+1);
  return 1;
}
static int evidence_end(Evidence *e,int keep) {
  int ok=1;
  if(!*e->dir) return 1;
  for(unsigned i=1;i<=2;i++)
    if(unlink(e->file[i]) && (keep || errno!=ENOENT)) ok=0;
  if(keep && ok) return 1;
  for(unsigned i=0;i<5;i++) if(i!=1 && i!=2)
    if(unlink(e->file[i]) && errno!=ENOENT) ok=0;
  if(rmdir(e->dir)) ok=0;
  return ok;
}
static int public_file(const char *path,unsigned char *data,size_t len,int output) {
  int fd=output?open(path,O_WRONLY|O_CREAT|O_EXCL,0600):open(path,O_RDONLY);
  struct stat st;
  unsigned char end;
  int ok=fd>=0 && !fstat(fd,&st) && S_ISREG(st.st_mode) &&
         st.st_nlink==1 && st.st_uid==geteuid() && !(st.st_mode&077) &&
         exact(fd,data,len,output) && (output || read(fd,&end,1)==0);
  return shut(&fd) && ok;
}
static int read_back(Evidence *e,Watch *w,unsigned char *pub,char **row,uint64_t start) {
  unsigned char first[1136],other[1136],members[192];
  char *args[]={row[1],"verify-t4","--record",e->file[0],"--public",e->file[3],
                "--members",e->file[4],"--wrkon",row[3],"--timeout","180000",NULL};
  const char line[]="verify-t4 ok n=3 profile=4/3 bit=1 settle=filled\n";
  Child reader={0};
  int ok=0;
  reader.out.fd=reader.err.fd=-1;
  if(!watch_done(w)) return 0;
  /* Freeze independent inputs before opening any BTR1. */
  memcpy(members,w->roster.keys,sizeof members);
  if(!public_file(e->file[3],pub,240,1) || !public_file(e->file[4],members,sizeof members,1))
    goto done;
  for(unsigned i=0;i<3;i++) {
    if(!public_file(e->file[i],i?other:first,sizeof first,0) ||
       (i && memcmp(first,other,sizeof first))) goto done;
  }
  if(memcmp(first,"BTR1",4) || mb_get(first+4)!=1 || mb_get(first+8)!=284 ||
     mb_get(first+12)!=1 || mb_get(first+16)!=1 || mb_get(first+20) ||
     mb_get(first+24)!=1 || mb_get(first+28) || memcmp(first+32,pub,240)) goto done;
  for(unsigned i=0;i<3;i++)
    if(memcmp(first+368+256*i,members+64*i,64)) goto done;
  ok=child_io(&reader,args,NULL,NULL) && collect_until(&reader,1,start,2370)==1 &&
     !reader.pid && WIFEXITED(reader.status) && !WEXITSTATUS(reader.status) &&
     reader.out.fd==-1 && reader.err.fd==-1 && !reader.err.len &&
     reader.out.len==sizeof line-1 && !memcmp(reader.out.bytes,line,sizeof line-1);
done:
  mb_wipe(members,sizeof members);
  mb_wipe(first,sizeof first); mb_wipe(other,sizeof other);
  return finish_children(&reader,1) && ok;
}
static int launch(unsigned n,int complete,unsigned bit,char **row) {
  const unsigned v[6]={3,2,2,1,2,4};
  int settle=complete==2;
  int exporting=settle && row && !strcmp(row[0],"G05");
  Watch *watch=NULL;
  Evidence evidence={0};
  static const uint32_t small_cd[8]={
    0x3ee55a42,0xced7340a,0x9e0585e1,0xbf0ca7d4,0x8cdd026d,0x54436083,0xae4c0490,0x13067bb3
  };
  static const uint32_t digest[8]={
    0xf97cb472,0x026e8ef2,0x43717ef1,0xfaf34ca8,0x1ce39341,0x487dc295,0x6e717cb7,0x0c2dae30
  };
  Child c[4]={0};
  unsigned char meta[48]={0},pub[240]={0},share[4][16]={{0}};
  char path[1024],hex[97];
  uint64_t start;
  int fds[16],fd=-1,created=0,rc=2;
  for(unsigned i=0;i<16;i++) fds[i]=-1;
  for(unsigned i=0;i<n;i++) c[i].out.fd=c[i].err.fd=-1;
  if(!mb_protect() || mb_system.now(NULL,&start) ||
     (settle?(!example(v) || n!=(row?3u:2u) || bit!=1):!oracle(54+bit,bit)) ||
     getentropy(meta,32) || !memcmp(meta,(unsigned char[32]){0},32)) return 2;
  memcpy(pub,"BPC1",4);
  pub[4]=1; pub[8]=(unsigned char)n;
  memcpy(pub+16,meta,32);
  for(unsigned i=0;i<8;i++) mb_put(pub+48+4*i,digest[i]);
  pub[80]=1; pub[88]=1; pub[92]=1;
  if(complete) {
    for(unsigned j=0;j<8;j++) {
      mb_put(pub+100+4*j,T4_STMT[j]);
      mb_put(pub+132+4*j,T4_RID[j]);
    }
    for(unsigned j=0;j<16;j++) mb_put(pub+164+4*j,T4_FIX_S6[1+j]);
    pub[228]=1;
  }
  /* o=bit, m=1. Exercise both private lanes away from index zero. */
  share[0][0]=(unsigned char)((n-1)%2);
  share[0][0]^=(unsigned char)bit;
  for(unsigned i=1;i<n;i++) share[i][0]=1;
  share[1][8]=1;
  if(settle) {
    pub[12]=1; pub[236]=1; pub[228]=3;
    for(unsigned j=0;j<8;j++) mb_put(pub+48+4*j,small_cd[j]);
    for(unsigned j=0;j<4;j++) mb_put(pub+80+4*j,v[j+2]);
    unsigned a=row && !exporting?3:5,b=15^a;
    share[0][0]=(unsigned char)a; share[0][8]=(unsigned char)b;
    if(n==3) {
      share[1][0]=(unsigned char)b; share[1][8]=(unsigned char)a;
    }
    share[n-1][0]=(unsigned char)(a^(n==3?b:0)^v[0]);
    share[n-1][8]=(unsigned char)(b^(n==3?a:0)^v[1]);
  }
  for(unsigned j=0;j<2;j++) {
    unsigned x=0;
    for(unsigned i=0;i<n;i++) x^=share[i][8*j];
    if(x!=(settle?v[j]:j?1:bit) || !share[1][8*j]) goto done;
  }
  fd=context_file(path);
  if(fd<0) goto done;
  created=1;
  if(!exact(fd,pub,sizeof pub,1) || !shut(&fd)) goto done;
  if(exporting) {
    watch=calloc(1,sizeof *watch);
    if(!watch) goto done;
    init_watch(watch);
    if(!evidence_start(&evidence)) goto done;
  }
  rc=reserve(fds,n,meta);
  if(!rc && watch) rc=bind_watch(watch,meta);
  for(unsigned i=0;i<16;i++) if(!shut(fds+i)) rc=2;
  if(rc) goto done;
  for(unsigned j=0;j<48;j++) snprintf(hex+2*j,3,"%02x",(unsigned)meta[j]);
  rc=2;
  if(row) hex[64]=0;
  for(unsigned i=0;i<n;i++) {
    if(row) {
      if(!public_child(c+i,i,n,path,hex,meta,share[i],row,settle,watch,
                       exporting?evidence.file[i]:NULL)) goto done;
    } else if(!start_child(c+i,i,n,path,hex,share[i],settle?"settle":complete?"complete":"worker"))
        goto done;
  }
  mb_wipe(share,sizeof share);
  if(row) {
    if(collect_watch(c,n,start,exporting?2370:n==2?870:n==3?1170:1770,watch)==1) {
      rc=settle?signed_result(c,n,bit,1):public_result(c,n,bit);
      if(rc) for(unsigned i=0;i<n;i++)
        fprintf(stderr,"%s member %u wait=%d out=%zu err=%zu\n",row[0],i,
                c[i].status,c[i].out.len,c[i].err.len);
    } else fprintf(stderr,"%s incomplete collection\n",row[0]);
  } else if(collect_until(c,n,start,complete==1?870:1150)==1)
    rc=complete?signed_result(c,n,bit,settle):assess(c,n);
done:
  mb_wipe(share,sizeof share);
  if(!finish_children(c,n)) rc=2;
  if(!finish_file(&fd,created,path)) rc=2;
  if(!rc && watch && !read_back(&evidence,watch,pub,row,start)) {
    fputs("G05 public record recheck failed\n",stderr);
    rc=1;
  }
  if(watch && !end_watch(watch)) rc=2;
  if(!evidence_end(&evidence,!rc)) rc=2;
  if(!rc && row && settle)
    printf("member %s n=3 pf=1 clear=1 signed=3 settle=filled\n",row[0]);
  else if(!rc && row) printf("member %s n=%u pf=0 clear=%u signed=%u settle=na\n",row[0],n,bit,n);
  else if(!rc && settle) printf("U5 signed n=2 profile=4/3 bit=1 settle=filled\n");
  else if(!rc && complete) printf("U5 signed n=%u profile=1/1 bit=%u oracle=64\n",n,bit);
  else if(!rc) printf("U4 pool n=%u profile=1/1 members=%u oracle=64\n",n,n);
  return ferror(stdout)?2:rc;
}
/* Negative process controls run only in this test executable. */
#define EXPECT(x) do { if(!(x)) { fprintf(stderr,"control line %d\n",__LINE__); return 1; } } while(0)
static void verdict(Child *c,unsigned i,int rc,const char *error) {
  memset(c,0,sizeof *c);
  c->out.fd=c->err.fd=-1;
  c->status=rc<<8;
  if(!rc) c->out.len=(size_t)format(c->out.bytes,BOUND,i,2);
  c->err.len=strlen(error);
  memcpy(c->err.bytes,error,c->err.len);
}
static int decisions(void) {
  Child c[2];
  const char *bind_line="member error reason=bad_config detail=listen stage=0 peer=0 slot=0 tag=-\n";
  verdict(c,0,5,"member error reason=late_message detail=read stage=0 peer=1 slot=0 tag=-\n");
  verdict(c+1,1,75,bind_line);
  EXPECT(assess(c,2)==1);
  verdict(c,0,4,"member error reason=lost_link detail=refused stage=0 peer=1 slot=0 tag=-\n");
  EXPECT(assess(c,2)==75);
  c[1].err.len--;
  EXPECT(assess(c,2)==1);
  verdict(c+1,1,75,bind_line);
  c[0].err.bytes[54]^=1;
  EXPECT(assess(c,2)==1);
  verdict(c,0,0,"");
  EXPECT(assess(c,2)==1);
  verdict(c+1,1,0,"");
  EXPECT(!assess(c,2));
  c[1].pid=1;
  EXPECT(assess(c,2)==1);
  c[1].pid=0; c[1].status=SIGTERM;
  EXPECT(assess(c,2)==1);
  verdict(c+1,0,0,"");
  EXPECT(assess(c,2)==1);
  verdict(c+1,1,0,"x");
  EXPECT(assess(c,2)==1);
  c[1].err.len=0; c[1].out.len--;
  EXPECT(assess(c,2)==1);
  {
    char path[1024];
    EXPECT(tmp_path(path,sizeof path,"cleanup-XXXXXX"));
    int fd=mkstemp(path);
    EXPECT(fd>=0 && !close(fd));
    EXPECT(!finish_file(&fd,1,path) && fd==-1);
    /* Check the real directory entry, removing a red-test remnant. */
    EXPECT(unlink(path)<0 && errno==ENOENT);
  }
  return 0;
}
/* Synthetic public key observations. Every copy must agree with its
   origin, independent of arrival order or any exported bytes. */
static int observations(void) {
  Roster r={0};
  Lane lane={0};
  unsigned char sid[32]={1},*h=lane.buf;
  unsigned char key[3][64]={{3},{2},{1}};
  mb_put(h,144); memcpy(h+4,"BWM1",4); mb_put(h+8,1);
  memcpy(h+16,sid,32); mb_put(h+60,15); mb_put(h+68,262); mb_put(h+80,16);
  for(unsigned i=0;i<3;i++) for(unsigned j=0;j<3;j++) if(i!=j) {
    mb_put(h+48,i); mb_put(h+52,j);
    for(unsigned k=0;k<4;k++) {
      lane.round=287+(i<j)+k;
      mb_put(h+12,k?5:4); mb_put(h+56,k?k-1:i); mb_put(h+64,lane.round);
      EXPECT(relay_header(&lane,i,j,sid) && lane.pk && lane.origin==(k?k-1:i));
      for(unsigned pos=0;pos<84;pos++) {
        h[pos]^=1;
        EXPECT(!relay_header(&lane,i,j,sid));
        h[pos]^=1;
      }
    }
    mb_put(h+64,++lane.round);
    EXPECT(!relay_header(&lane,i,j,sid));
  }
  EXPECT(!unanimous(&r) && !observe(&r,3,key[0]));
  for(unsigned i=0;i<8;i++) for(unsigned j=3;j>0;j--) {
    EXPECT(!unanimous(&r));
    EXPECT(observe(&r,j-1,key[j-1]));
  }
  EXPECT(unanimous(&r) && !memcmp(r.keys,key,sizeof key));
  EXPECT(!observe(&r,1,key[1]));
  r.count[2]--;
  key[2][63]=1;
  EXPECT(!observe(&r,2,key[2]) && !unanimous(&r));
  r.count[2]++;
  memcpy(r.keys[0],r.keys[2],64);
  EXPECT(!unanimous(&r));
  return 0;
}
static int probe_worker(const char *mode,unsigned me) {
  unsigned char b[BOUND]={0};
  long maxfd=sysconf(_SC_OPEN_MAX);
  if(maxfd<9 || maxfd>INT_MAX || getpgrp()!=getppid()) return 7;
  for(int i=4;i<maxfd;i++) if(fcntl(i,F_GETFD)>=0 || errno!=EBADF) return 8;
  if(!exact(3,b,16,0) || read(3,b+16,1)!=0 || close(3)) return 9;
  for(unsigned i=0;i<16;i++) if(b[i]!=17*me+i) return 10;
  mb_wipe(b,sizeof b);
  if(!strcmp(mode,"signal")) { raise(SIGKILL); return 11; }
  if(!strcmp(mode,"timeout")) { for(;;) pause(); }
  if(!strcmp(mode,"overflow")) return !exact(2,b,sizeof b,1);
  memset(b,'a'+(int)me,sizeof b);
  if(!exact(1,b,BOUND-1,1)) return 12;
  memset(b,'A'+(int)me,sizeof b);
  return !exact(2,b,BOUND-1,1);
}
static int err_exact(const Child *c,int want_rc,const char *line) {
  size_t len=strlen(line);
  return !c->pid && c->out.fd==-1 && c->err.fd==-1 && WIFEXITED(c->status) &&
         WEXITSTATUS(c->status)==want_rc && !c->out.len && c->err.len==len &&
         !memcmp(c->err.bytes,line,len);
}
static int secondary_loss(const Child *c,unsigned stage,unsigned peer,
                          unsigned slot1,unsigned slot2) {
  const char *details[]={"eof","reset","pipe"};
  unsigned slots[2]={slot1,slot2};
  for(unsigned i=0;i<3;i++) for(unsigned j=0;j<(slot1==slot2?1u:2u);j++) {
    char line[160];
    int k=snprintf(line,sizeof line,
      "member error reason=lost_link detail=%s stage=%u peer=%u slot=%u tag=-\n",
      details[i],stage,peer,slots[j]);
    if(k>0 && (size_t)k<sizeof line && err_exact(c,4,line)) return 1;
  }
  return 0;
}
static void fill_pub(unsigned char pub[240],unsigned n,int settle,const unsigned char sid[32]) {
  static const uint32_t small_cd[8]={
    0x3ee55a42,0xced7340a,0x9e0585e1,0xbf0ca7d4,0x8cdd026d,0x54436083,0xae4c0490,0x13067bb3
  };
  static const uint32_t tiny_cd[8]={
    0xf97cb472,0x026e8ef2,0x43717ef1,0xfaf34ca8,0x1ce39341,0x487dc295,0x6e717cb7,0x0c2dae30
  };
  const unsigned v[4]={2,1,2,4};
  memset(pub,0,240);
  memcpy(pub,"BPC1",4);
  pub[4]=1; pub[8]=(unsigned char)n;
  memcpy(pub+16,sid,32);
  for(unsigned i=0;i<8;i++) mb_put(pub+48+4*i,settle?small_cd[i]:tiny_cd[i]);
  for(unsigned i=0;i<8;i++) {
    mb_put(pub+100+4*i,T4_STMT[i]);
    mb_put(pub+132+4*i,T4_RID[i]);
  }
  for(unsigned i=0;i<16;i++) mb_put(pub+164+4*i,T4_FIX_S6[1+i]);
  if(settle) {
    pub[12]=1; pub[236]=1; pub[228]=3;
    for(unsigned i=0;i<4;i++) mb_put(pub+80+4*i,v[i]);
  } else {
    pub[80]=1; pub[88]=1; pub[92]=1; pub[228]=1;
  }
}
static int spawn_member(Child *c,unsigned me,unsigned n,char *path,char *sid,
                        const unsigned ports[4],unsigned char *share,char **row,
                        int settle,unsigned timeout_ms,const char *record) {
  char id[4],count[4],tmo[16],endpoint[4][32];
  char *args[36]={row[1],"member","--me",id,"--n",count,"--listen",endpoint[me],
    "--wrk",row[2],"--wrkon",row[3],"--circ",settle?SMALL:TINY,"--profile",settle?"4/3":"1/1",
    "--session",sid,"--public",path,"--private-fd","3","--timeout",tmo};
  unsigned k=24;
  snprintf(id,sizeof id,"%u",me);
  snprintf(count,sizeof count,"%u",n);
  snprintf(tmo,sizeof tmo,"%u",timeout_ms);
  for(unsigned i=0;i<n;i++) {
    if(i==me) snprintf(endpoint[i],sizeof endpoint[i],"127.0.0.1:%u",ports[i]);
    else {
      snprintf(endpoint[i],sizeof endpoint[i],"%u=127.0.0.1:%u",i,ports[i]);
      args[k++]="--peer"; args[k++]=endpoint[i];
    }
  }
  if(settle) {
    args[k++]="--settle-s13b"; args[k++]=row[4];
    if(record) { args[k++]="--t4-record-fd"; args[k++]="4"; }
  }
  args[k]=NULL;
  return child_io(c,args,share,record);
}
static int make_priv_dir(char *dir,size_t cap,const char *tag) {
  unsigned char suffix[12];
  int pos=snprintf(dir,cap,"%s/%s-",tmp_root(),tag);
  if(pos<=0 || (size_t)pos+25>cap || getentropy(suffix,sizeof suffix)) goto failed;
  for(unsigned i=0;i<sizeof suffix;i++)
    if(snprintf(dir+pos+2*i,3,"%02x",(unsigned)suffix[i])!=2) goto failed;
  if(!mkdir(dir,0700)) return 1;
failed:
  /* Only exclusive creation grants either caller cleanup ownership. */
  if(cap) *dir=0;
  return 0;
}
static int empty_regular(const char *path) {
  struct stat st;
  return !stat(path,&st) && S_ISREG(st.st_mode) && st.st_nlink==1 &&
         st.st_uid==geteuid() && !(st.st_mode&077) && !st.st_size;
}
static int reserve_range(int *fds,unsigned n,unsigned *base_out) {
  unsigned base=0;
  for(unsigned j=0;j<n;j++) {
    struct sockaddr_in a={0};
    socklen_t len=sizeof a;
    int fd=socket(AF_INET,SOCK_STREAM,0);
    if(fd<0) return 2;
    fds[j]=fd;
    a.sin_family=AF_INET; a.sin_addr.s_addr=htonl(0x7f000001u);
    a.sin_port=htons((uint16_t)(base+j));
    if(bind(fd,(struct sockaddr *)&a,sizeof a)) return errno==EADDRINUSE?75:2;
    if(!j) {
      if(getsockname(fd,(struct sockaddr *)&a,&len)) return 2;
      base=ntohs(a.sin_port);
      if(!base || base>65536-n) return 2;
      *base_out=base;
    }
  }
  return 0;
}
static int reserve_at(int *fds,unsigned n,unsigned base) {
  int rc=0;
  if(!base || base>65536-n) return 2;
  for(unsigned j=0;j<n;j++) {
    struct sockaddr_in a={0};
    int fd=socket(AF_INET,SOCK_STREAM,0);
    if(fd<0) { rc=2; break; }
    fds[j]=fd;
    a.sin_family=AF_INET; a.sin_addr.s_addr=htonl(0x7f000001u);
    a.sin_port=htons((uint16_t)(base+j));
    if(bind(fd,(struct sockaddr *)&a,sizeof a)) { rc=errno==EADDRINUSE?75:2; break; }
  }
  if(rc) for(unsigned j=0;j<n;j++) if(!shut(fds+j)) rc=2;
  return rc;
}
static int parse_hello(const unsigned char *sid,unsigned from,unsigned to,
                       const unsigned char *buf,const uint32_t pub_w[60]) {
  MbArgs a={0};
  MbFrame f={HELLO,from,to,from,0,0,0,0,0,60};
  uint32_t got[60];
  a.n=2; memcpy(a.sid,sid,32);
  return mb_parse(&a,&f,buf,324,got)==OK && !memcmp(got,pub_w,sizeof got);
}
static int parse_ready(const unsigned char *sid,unsigned from,unsigned to,const unsigned char *buf) {
  MbArgs a={0};
  MbFrame f={READY,from,to,from,0,1,0,0,0,0};
  a.n=2; memcpy(a.sid,sid,32);
  return mb_parse(&a,&f,buf,84,NULL)==OK;
}
static int run_scripted(const char *id,char **row) {
  int is_g07=!strcmp(id,"G07"),is_g08=!strcmp(id,"G08"),is_g09=!strcmp(id,"G09");
  int is_g10=!strcmp(id,"G10"),is_g12=!strcmp(id,"G12");
  int is_abort=!strcmp(id,"abort-export"),is_eof=!strcmp(id,"stress-eof");
  int is_trunc=!strcmp(id,"stress-trunc"),is_drib=!strcmp(id,"stress-dribble");
  int dial_peer=is_eof || is_trunc;
  unsigned me=dial_peer?1u:0u,peer=1u-me;
  int settle=is_abort;
  unsigned tmo=(is_g07 || is_g08)?6000u:15000u;
  unsigned ports[4]={0},retries=0;
  unsigned char meta[48]={0},pub[240]={0},share[16]={0};
  unsigned char rx[408]={0},tx[492]={0};
  uint32_t pub_w[60];
  char path[1024],hex[65],pdir[48]={0},rec[80]={0};
  Child c={0};
  int fds[4]={-1,-1,-1,-1},fd=-1,created=0,listener=-1,pfd=-1,pending=0;
  int got_hello=0,got_ready=0,did_fin=0,signaled=0,tx_done=0,rx_eof=0,rc=2;
  size_t rx_used=0,tx_sent=0,tx_len=0;
  uint64_t start,next_dial=0,next_byte=0;
  c.out.fd=c.err.fd=-1;
  if(!mb_protect() || mb_system.now(NULL,&start) || getentropy(meta,32) ||
     !memcmp(meta,(unsigned char[32]){0},32)) return 2;
  if(settle) {
    const unsigned v[6]={3,2,2,1,2,4};
    if(!example(v)) return 2;
    share[0]=5; share[8]=10;
  } else {
    share[0]=1; share[8]=0;
  }
  fill_pub(pub,2,settle,meta);
  for(unsigned i=0;i<60;i++) pub_w[i]=mb_get(pub+4*i);
  fd=context_file(path);
  if(fd<0) goto done;
  created=1;
  if(!exact(fd,pub,sizeof pub,1) || !shut(&fd)) goto done;
  if(is_abort) {
    if(!make_priv_dir(pdir,sizeof pdir,"abt") ||
       snprintf(rec,sizeof rec,"%s/record",pdir)<=0) goto done;
  }
  rc=reserve(fds,2,meta);
  if(rc) goto done;
  ports[0]=mb_get(meta+32); ports[1]=mb_get(meta+36);
  if(!is_g07 && !dial_peer) {
    listener=fds[2]; fds[2]=-1;
    if(fcntl(listener,F_SETFL,O_NONBLOCK) || listen(listener,2)) { rc=2; goto done; }
  }
  for(unsigned i=0;i<4;i++) if(!shut(fds+i)) { rc=2; goto done; }
  for(unsigned i=0;i<32;i++) snprintf(hex+2*i,3,"%02x",(unsigned)meta[i]);
  rc=2;
  {
    MbArgs a={0};
    MbFrame hf={HELLO,peer,me,peer,0,0,0,0,0,60};
    MbFrame rf={READY,peer,me,peer,0,1,0,0,0,0};
    a.n=2; memcpy(a.sid,meta,32);
    if(is_g09 || is_abort) {
      if(mb_header(&a,&hf,tx,sizeof tx,pub_w)!=324) goto done;
      tx[16]^=1; tx_len=324;
    } else if(is_g10) {
      if(mb_header(&a,&hf,tx,sizeof tx,pub_w)!=324) goto done;
      tx_len=85;
    } else if(is_eof) {
      if(mb_header(&a,&hf,tx,sizeof tx,pub_w)!=324) goto done;
      tx_len=324;
    } else if(is_trunc) {
      if(mb_header(&a,&hf,tx,sizeof tx,pub_w)!=324) goto done;
      tx_len=204;
    } else if(is_drib) {
      if(mb_header(&a,&hf,tx,sizeof tx,pub_w)!=324 ||
         mb_header(&a,&rf,tx+324,sizeof tx-324,NULL)!=84) goto done;
      unsigned char *b=tx+408;
      mb_put(b,80+4*18944); memcpy(b+4,"BWM1",4); mb_put(b+8,1); mb_put(b+12,POINT);
      memcpy(b+16,meta,32); mb_put(b+48,peer); mb_put(b+52,me); mb_put(b+56,peer);
      mb_put(b+60,99); mb_put(b+64,2); mb_put(b+68,B1); mb_put(b+72,1);
      mb_put(b+76,0); mb_put(b+80,18944);
      tx_len=492;
    }
  }
  if(!spawn_member(&c,me,2,path,hex,ports,share,row,settle,tmo,is_abort?rec:NULL)) goto done;
  mb_wipe(share,sizeof share);
  for(;;) {
    struct pollfd pf[4];
    Capture *cap[2];
    uint64_t now;
    unsigned k=0;
    int pi=-1;
    if(mb_system.stopped(NULL) || mb_system.now(NULL,&now)) goto done;
    if(now-start>=25000000000ULL) goto done;
    if(c.pid>0) {
      pid_t r=waitpid(c.pid,&c.status,WNOHANG);
      if(r<0 && errno!=EINTR) goto done;
      if(r>0) {
        c.pid=0;
        if(!WIFEXITED(c.status)) goto done;
      }
    }
    if(c.out.fd>=0) cap[k++]=&c.out;
    if(c.err.fd>=0) cap[k++]=&c.err;
    if(!k && !c.pid) break;
    for(unsigned j=0;j<k;j++) pf[j]=(struct pollfd){cap[j]->fd,POLLIN,0};
    if(dial_peer && pfd<0 && !rx_eof && now>=next_dial) {
      struct sockaddr_in a={0};
      pfd=socket(AF_INET,SOCK_STREAM,0);
      if(pfd<0 || !fast_socket(pfd)) goto done;
      a.sin_family=AF_INET; a.sin_addr.s_addr=htonl(0x7f000001u);
      a.sin_port=htons((uint16_t)ports[1]);
      if(connect(pfd,(struct sockaddr *)&a,sizeof a)) {
        if(errno==EINPROGRESS) pending=1;
        else if(errno==ECONNREFUSED) {
          if(!shut(&pfd)) goto done;
          next_dial=now+1000000ULL*(retries<4?20u<<retries:250u);
          if(retries<4) retries++;
        } else goto done;
      }
    }
    if(listener>=0) { pi=(int)k; pf[k++]=(struct pollfd){listener,POLLIN,0}; }
    else if(pfd>=0) {
      short ev=0;
      if(pending) ev=POLLOUT;
      else {
        if(!rx_eof) ev|=POLLIN;
        size_t limit=tx_len;
        if(is_drib && !got_ready && limit>408) limit=408;
        if(got_hello && !tx_done && tx_sent<limit && (!is_drib || now>=next_byte)) ev|=POLLOUT;
      }
      if(ev) { pi=(int)k; pf[k++]=(struct pollfd){pfd,ev,0}; }
    }
    if(poll(pf,k,is_drib?1:20)<0) { if(errno==EINTR) continue; goto done; }
    for(unsigned j=0;j<(pi<0?k:(unsigned)pi);j++) if(pf[j].revents && !drain(cap[j])) goto done;
    if(pi>=0 && pf[pi].revents) {
      short rev=pf[pi].revents;
      if(rev&POLLNVAL) goto done;
      if(listener>=0) {
        pfd=accept(listener,NULL,NULL);
        if(pfd<0) { if(errno!=EINTR && errno!=EAGAIN && errno!=EWOULDBLOCK) goto done; }
        else if(!shut(&listener) || !fast_socket(pfd)) goto done;
      } else if(pending) {
        int e=0;
        socklen_t elen=sizeof e;
        if(getsockopt(pfd,SOL_SOCKET,SO_ERROR,&e,&elen) || elen!=sizeof e) goto done;
        pending=0;
        if(e) {
          if(e!=ECONNREFUSED || !shut(&pfd)) goto done;
          next_dial=now+1000000ULL*(retries<4?20u<<retries:250u);
          if(retries<4) retries++;
        }
      } else {
        if((pf[pi].events&POLLIN) && (rev&(POLLIN|POLLHUP|POLLERR))) {
          unsigned char sink[1024];
          size_t want=!got_hello?324-rx_used:(is_drib && !got_ready)?408-rx_used:sizeof sink;
          unsigned char *dst=(!got_hello || (is_drib && !got_ready))?rx+rx_used:sink;
          ssize_t nr=read(pfd,dst,want);
          if(nr<0) {
            if(errno!=EINTR && errno!=EAGAIN && errno!=EWOULDBLOCK) { rx_eof=1; tx_done=1; }
          } else if(!nr) {
            rx_eof=1;
          } else if(!got_hello) {
            rx_used+=(size_t)nr;
            if(rx_used==324) {
              if(!parse_hello(meta,me,peer,rx,pub_w)) goto done;
              got_hello=1;
              if(is_g12 && c.pid>0) {
                if(kill(c.pid,SIGTERM)) goto done;
                signaled=1;
              }
            }
          } else if(is_drib && !got_ready) {
            rx_used+=(size_t)nr;
            if(rx_used==408) {
              if(!parse_ready(meta,me,peer,rx+324)) goto done;
              got_ready=1;
            }
          } else if(is_g08) {
            goto done;
          }
        }
        if((pf[pi].events&POLLOUT) && (rev&(POLLOUT|POLLHUP|POLLERR))) {
          size_t limit=tx_len;
          if(is_drib && !got_ready && limit>408) limit=408;
          size_t chunk=is_drib?1u:(limit-tx_sent);
          ssize_t nw=write(pfd,tx+tx_sent,chunk);
          if(nw<0) {
            if(errno!=EINTR && errno!=EAGAIN && errno!=EWOULDBLOCK) tx_done=1;
          } else if(nw>0) {
            tx_sent+=(size_t)nw;
            if(is_drib) next_byte=now+1000000ULL;
            if(tx_sent==tx_len) {
              tx_done=1;
              if((is_g10 || is_eof || is_trunc) && !did_fin) {
                if(shutdown(pfd,SHUT_WR)) goto done;
                did_fin=1;
              }
            }
          }
        }
      }
    }
  }
  if(is_g07) {
    if(err_exact(&c,4,"member error reason=lost_link detail=refused stage=0 peer=1 slot=0 tag=-\n"))
      rc=0;
  } else if(is_g08) {
    if(got_hello &&
       err_exact(&c,5,"member error reason=late_message detail=read stage=0 peer=1 slot=0 tag=-\n"))
      rc=0;
  } else if(is_g09) {
    if(got_hello && tx_sent>=84 &&
       err_exact(&c,6,"member error reason=bad_message detail=session stage=0 peer=1 slot=0 tag=-\n"))
      rc=0;
  } else if(is_g10) {
    if(got_hello && tx_sent==85 && did_fin &&
       err_exact(&c,6,"member error reason=bad_message detail=truncated stage=0 peer=1 slot=0 tag=-\n"))
      rc=0;
  } else if(is_g12) {
    if(got_hello && signaled &&
       (err_exact(&c,143,"member error reason=interrupted detail=term stage=0 peer=1 slot=0 tag=-\n") ||
        err_exact(&c,143,"member error reason=interrupted detail=term stage=0 peer=- slot=0 tag=-\n")))
      rc=0;
  } else if(is_abort) {
    if(got_hello && tx_sent>=84 && empty_regular(rec) &&
       err_exact(&c,6,"member error reason=bad_message detail=session stage=0 peer=1 slot=0 tag=-\n"))
      rc=0;
  } else if(is_eof) {
    if(got_hello && tx_sent==324 && did_fin &&
       err_exact(&c,4,"member error reason=lost_link detail=eof stage=0 peer=0 slot=0 tag=-\n"))
      rc=0;
  } else if(is_trunc) {
    if(got_hello && tx_sent==204 && did_fin &&
       err_exact(&c,6,"member error reason=bad_message detail=truncated stage=0 peer=0 slot=0 tag=-\n"))
      rc=0;
  } else if(is_drib) {
    if(got_hello && got_ready && tx_sent>=492 &&
       err_exact(&c,6,"member error reason=bad_message detail=stage stage=1 peer=1 slot=256 tag=-\n"))
      rc=0;
  }
  if(rc) fprintf(stderr,"%s child wait=%d out=%zu err=%zu hello=%d ready=%d sent=%zu\n",
                 id,c.status,c.out.len,c.err.len,got_hello,got_ready,tx_sent);
done:
  mb_wipe(share,sizeof share);
  if(!shut(&listener)) rc=2;
  if(!shut(&pfd)) rc=2;
  for(unsigned i=0;i<4;i++) if(!shut(fds+i)) rc=2;
  if(!finish_children(&c,1)) rc=2;
  if(!finish_file(&fd,created,path)) rc=2;
  if(*pdir) {
    if(unlink(rec) && errno!=ENOENT) rc=2;
    if(rmdir(pdir) && errno!=ENOENT) rc=2;
  }
  if(!rc) {
    if(is_g07) printf("member G07 lost_link refused 4\n");
    else if(is_g08) printf("member G08 late_message read 5\n");
    else if(is_g09) printf("member G09 bad_message session 6\n");
    else if(is_g10) printf("member G10 bad_message truncated 6\n");
    else if(is_g12) printf("member G12 interrupted term 143\n");
    else if(is_abort) printf("member abort-export pf=1 bad_message session 6 empty=1\n");
    else if(is_eof) printf("member stress-eof me=1 lost_link eof 4\n");
    else if(is_trunc) printf("member stress-trunc me=1 bad_message truncated 6\n");
    else if(is_drib) printf("member stress-dribble bad_message stage 6\n");
  }
  return ferror(stdout)?2:rc;
}
typedef struct {
  unsigned char buf[16384];
  size_t need,used,sent;
  unsigned round,left,target;
  int eof;
} FaultLane;
typedef struct {
  unsigned lo,hi,port,retries;
  unsigned target_kind,target_stage,target_slot,target_words,flip_off;
  unsigned char sid[32];
  uint64_t next;
  int listener,fd[2],pending,injected;
  FaultLane lane[2];
} FaultBridge;
static int fault_forward(FaultBridge *b,unsigned i,const struct pollfd *p) {
  FaultLane *l=b->lane+i;
  unsigned from=i?b->hi:b->lo,to=i?b->lo:b->hi;
  int sending=l->used==l->need;
  ssize_t n;
  if(l->eof) return 1;
  if(sending) {
    if(!(p[1-i].revents&(POLLOUT|POLLHUP|POLLERR))) return 1;
    n=write(b->fd[1-i],l->buf+l->sent,l->need-l->sent);
  } else {
    if(!(p[i].revents&(POLLIN|POLLHUP|POLLERR))) return 1;
    n=read(b->fd[i],l->buf+l->used,l->need-l->used);
  }
  if(n<0) {
    if(errno==EINTR || errno==EAGAIN || errno==EWOULDBLOCK) return 1;
    l->eof=1;
    if(!sending) (void)shutdown(b->fd[1-i],SHUT_WR);
    return 1;
  }
  if(!n) {
    l->eof=1;
    if(!sending) (void)shutdown(b->fd[1-i],SHUT_WR);
    return 1;
  }
  if(!sending) {
    l->used+=(size_t)n;
    if(l->used!=l->need) return 1;
    if(!l->left) {
      const unsigned char *h=l->buf;
      unsigned words=mb_get(h+80);
      if(words>65536 || mb_get(h)!=80+4*words || memcmp(h+4,"BWM1",4) ||
         mb_get(h+8)!=1 || memcmp(h+16,b->sid,32) || mb_get(h+48)!=from ||
         mb_get(h+52)!=to || mb_get(h+64)!=l->round) return 0;
      l->target=!i && mb_get(h+12)==b->target_kind && mb_get(h+56)==from &&
                mb_get(h+60)==b->target_stage && mb_get(h+68)==b->target_slot &&
                !mb_get(h+72) && !mb_get(h+76) && words==b->target_words;
    } else if(l->target) {
      if(b->injected || b->flip_off>=l->need) return 0;
      l->buf[b->flip_off]^=1;
      b->injected=1;
      l->target=0;
    }
    return 1;
  }
  l->sent+=(size_t)n;
  if(l->sent==l->need) {
    if(!l->left) l->left=4*mb_get(l->buf+80);
    else l->left-=(unsigned)l->need;
    mb_wipe(l->buf,l->need);
    l->used=l->sent=0;
    if(!l->left) { l->round++; l->need=84; }
    else l->need=l->left>sizeof l->buf?sizeof l->buf:l->left;
  }
  return 1;
}
static int run_relay(const char *id,char **row) {
  int is_g11=!strcmp(id,"G11"),is_echo=!strcmp(id,"stress-echo");
  unsigned n=is_g11?2u:3u,hi=is_g11?1u:2u;
  Child c[3]={0};
  FaultBridge *fb=NULL;
  unsigned char meta[48]={0},pub[240]={0},share[3][16]={{0}};
  unsigned ports[4]={0},p0[4]={0},rbase=0;
  char path[1024],hex[65];
  int fds[16],rfds[4]={-1,-1,-1,-1},fd=-1,created=0,rc=2;
  uint64_t start;
  for(unsigned i=0;i<16;i++) fds[i]=-1;
  for(unsigned i=0;i<n;i++) c[i].out.fd=c[i].err.fd=-1;
  if(!mb_protect() || mb_system.now(NULL,&start) || !oracle(55,1) ||
     getentropy(meta,32) || !memcmp(meta,(unsigned char[32]){0},32)) return 2;
  fill_pub(pub,n,0,meta);
  share[0][0]=(unsigned char)((n-1)%2)^1u;
  for(unsigned i=1;i<n;i++) share[i][0]=1;
  share[1][8]=1;
  fd=context_file(path);
  if(fd<0) goto done;
  created=1;
  if(!exact(fd,pub,sizeof pub,1) || !shut(&fd)) goto done;
  fb=calloc(1,sizeof *fb);
  if(!fb) goto done;
  fb->lo=0; fb->hi=hi; fb->listener=fb->fd[0]=fb->fd[1]=-1;
  fb->lane[0].need=fb->lane[1].need=84;
  memcpy(fb->sid,meta,32);
  if(is_g11) {
    fb->target_kind=POINT; fb->target_stage=7; fb->target_slot=OB;
    fb->target_words=129; fb->flip_off=4;
  } else {
    fb->target_kind=CAST; fb->target_stage=5; fb->target_slot=CM;
    fb->target_words=8; fb->flip_off=0;
  }
  rc=reserve(fds,n,meta);
  if(!rc) rc=reserve_range(rfds,n,&rbase);
  if(!rc) {
    fb->listener=rfds[0]; rfds[0]=-1;
    if(fcntl(fb->listener,F_SETFL,O_NONBLOCK) || listen(fb->listener,3)) rc=2;
  }
  for(unsigned i=0;i<16;i++) if(!shut(fds+i)) rc=2;
  for(unsigned i=0;i<4;i++) if(!shut(rfds+i)) rc=2;
  if(rc) goto done;
  for(unsigned i=0;i<n;i++) ports[i]=p0[i]=mb_get(meta+32+4*i);
  p0[hi]=rbase;
  fb->port=ports[hi];
  for(unsigned i=0;i<32;i++) snprintf(hex+2*i,3,"%02x",(unsigned)meta[i]);
  rc=2;
  for(unsigned i=0;i<n;i++)
    if(!spawn_member(c+i,i,n,path,hex,i?ports:p0,share[i],row,0,180000,NULL)) goto done;
  mb_wipe(share,sizeof share);
  for(;;) {
    struct pollfd pf[8];
    Capture *cap[6];
    uint64_t now;
    unsigned k=0,alive=0;
    if(mb_system.stopped(NULL) || mb_system.now(NULL,&now)) goto done;
    if(now-start>=870000000000ULL) goto done;
    for(unsigned i=0;i<n;i++) {
      if(c[i].pid>0) {
        pid_t r=waitpid(c[i].pid,&c[i].status,WNOHANG);
        if(r<0 && errno!=EINTR) goto done;
        if(r>0) {
          c[i].pid=0;
          if(!WIFEXITED(c[i].status)) goto done;
        } else alive++;
      }
      if(c[i].out.fd>=0) cap[k++]=&c[i].out;
      if(c[i].err.fd>=0) cap[k++]=&c[i].err;
    }
    if(!k && !alive) break;
    for(unsigned j=0;j<k;j++) pf[j]=(struct pollfd){cap[j]->fd,POLLIN,0};
    pf[k]=pf[k+1]=(struct pollfd){-1,0,0};
    if(fb->listener>=0) pf[k]=(struct pollfd){fb->listener,POLLIN,0};
    else if(fb->fd[0]>=0) {
      if(fb->fd[1]<0 && now>=fb->next) {
        struct sockaddr_in a={0};
        fb->fd[1]=socket(AF_INET,SOCK_STREAM,0);
        if(fb->fd[1]<0 || !fast_socket(fb->fd[1])) goto done;
        a.sin_family=AF_INET; a.sin_addr.s_addr=htonl(0x7f000001u);
        a.sin_port=htons((uint16_t)fb->port);
        if(connect(fb->fd[1],(struct sockaddr *)&a,sizeof a)) {
          if(errno==EINPROGRESS) fb->pending=1;
          else if(errno==ECONNREFUSED) {
            if(!shut(fb->fd+1)) goto done;
            fb->next=now+1000000ULL*(fb->retries<4?20u<<fb->retries:250u);
            if(fb->retries<4) fb->retries++;
          } else goto done;
        }
      }
      if(fb->pending) pf[k+1]=(struct pollfd){fb->fd[1],POLLOUT,0};
      else if(fb->fd[1]>=0) {
        for(unsigned i=0;i<2;i++) {
          const FaultLane *l=fb->lane+i;
          if(l->eof) continue;
          if(l->used==l->need) pf[k+1-i].events|=POLLOUT;
          else pf[k+i].events|=POLLIN;
        }
        for(unsigned i=0;i<2;i++) if(pf[k+i].events) pf[k+i].fd=fb->fd[i];
      }
    }
    if(poll(pf,k+2,25)<0) { if(errno==EINTR) continue; goto done; }
    for(unsigned j=0;j<k;j++) if(pf[j].revents && !drain(cap[j])) goto done;
    if((pf[k].revents|pf[k+1].revents)&POLLNVAL) goto done;
    if(fb->listener>=0) {
      if(pf[k].revents) {
        fb->fd[0]=accept(fb->listener,NULL,NULL);
        if(fb->fd[0]<0) { if(errno!=EINTR && errno!=EAGAIN && errno!=EWOULDBLOCK) goto done; }
        else if(!shut(&fb->listener) || !fast_socket(fb->fd[0])) goto done;
      }
    } else if(fb->pending) {
      if(pf[k+1].revents) {
        int e=0;
        socklen_t elen=sizeof e;
        if(getsockopt(fb->fd[1],SOL_SOCKET,SO_ERROR,&e,&elen) || elen!=sizeof e) goto done;
        fb->pending=0;
        if(e) {
          if(e!=ECONNREFUSED || !shut(fb->fd+1)) goto done;
          fb->next=now+1000000ULL*(fb->retries<4?20u<<fb->retries:250u);
          if(fb->retries<4) fb->retries++;
        }
      }
    } else if(fb->fd[0]>=0 && fb->fd[1]>=0) {
      if(!fault_forward(fb,0,pf+k) || !fault_forward(fb,1,pf+k)) goto done;
    }
  }
  if(is_g11) {
    if(fb->injected==1 &&
       err_exact(c+1,1,"member error reason=guest_reject detail=badShare stage=7 peer=0 slot=8 tag=1\n") &&
       secondary_loss(c,7,1,8,259)) rc=0;
  } else if(is_echo) {
    int ok2=err_exact(c+2,6,"member error reason=bad_message detail=echo stage=5 peer=0 slot=6 tag=-\n");
    int ok0=err_exact(c,6,"member error reason=bad_message detail=echo stage=5 peer=2 slot=6 tag=-\n") ||
            secondary_loss(c,5,2,6,6) || secondary_loss(c,5,1,6,6);
    int ok1=err_exact(c+1,6,"member error reason=bad_message detail=echo stage=5 peer=2 slot=6 tag=-\n") ||
            secondary_loss(c+1,5,2,6,6) || secondary_loss(c+1,5,0,6,6);
    if(fb->injected==1 && ok2 && ok0 && ok1) rc=0;
  }
  if(rc) {
    fprintf(stderr,"%s injected=%d\n",id,fb->injected);
    for(unsigned i=0;i<n;i++)
      fprintf(stderr,"%s member %u wait=%d out=%zu err=%zu\n",
              id,i,c[i].status,c[i].out.len,c[i].err.len);
  }
done:
  mb_wipe(share,sizeof share);
  if(fb) {
    if(!shut(&fb->listener)) rc=2;
    if(!shut(fb->fd)) rc=2;
    if(!shut(fb->fd+1)) rc=2;
    mb_wipe(fb,sizeof *fb);
    free(fb);
  }
  for(unsigned i=0;i<16;i++) if(!shut(fds+i)) rc=2;
  for(unsigned i=0;i<4;i++) if(!shut(rfds+i)) rc=2;
  if(!finish_children(c,n)) rc=2;
  if(!finish_file(&fd,created,path)) rc=2;
  if(!rc) {
    if(is_g11) printf("member G11 guest_reject badShare 1 tag=1\n");
    else if(is_echo) printf("member stress-echo n=3 bad_message echo 6\n");
  }
  return ferror(stdout)?2:rc;
}
typedef struct {
  Member *m;
  int flipped;
} BadAtt;
static WasmErr bad_att_invoke(void *ctx,WasmInstance *v,uint32_t f,uint64_t limit,
                              uint64_t *r,WasmStats *s,WasmPoll check,void *arg,int *cancel) {
  BadAtt *b=ctx;
  WasmErr e=mb_system.invoke(NULL,v,f,limit,r,s,check,arg,cancel);
  if(e==WASM_OK && !*cancel && *r==0 && b->m->res.stage==15 && b->m->res.slot==ATT) {
    uint64_t w=0;
    if(wasm_mem_read_u64s(v,524560+8*4,&w,1)==WASM_OK) {
      w^=1;
      if(wasm_mem_write_u64s(v,524560+8*4,&w,1)==WASM_OK) b->flipped++;
    }
  }
  return e;
}
static int badatt_worker(int argc,char **argv) {
  MbArgs a={0};
  MbResult r;
  Member *m;
  BadAtt ctx={0};
  MbIO io=mb_system;
  unsigned char b[48];
  if(argc!=6 || getpgrp()!=getppid() || getpid()==getpgrp()) return 2;
  a.me=(unsigned)atoi(argv[2]); a.n=(unsigned)atoi(argv[3]);
  if(a.n!=3 || a.me!=2) return 2;
  a.public_path=argv[4]; a.circ=SMALL; a.pf=1;
  a.priv=3; a.export_fd=-1; a.timeout=180000; a.limit=WASM_STEP_LIMIT_DEFAULT;
  a.module[0]="build/wrk.wasm"; a.module[1]="build/wrkon.wasm"; a.module[2]="build/wrkfill.wasm";
  if(strlen(argv[5])!=96) return 2;
  for(unsigned j=0;j<48;j++) {
    unsigned x;
    if(sscanf(argv[5]+2*j,"%2x",&x)!=1) return 2;
    b[j]=(unsigned char)x;
  }
  memcpy(a.sid,b,32);
  for(unsigned j=0;j<a.n;j++) a.port[j]=mb_get(b+32+4*j);
  m=mb_start(&a,&r);
  if(!m) return 3;
  ctx.m=m;
  io.ctx=&ctx;
  io.invoke=bad_att_invoke;
  m->io=&io;
  if(mb_prepare(m) && mb_mesh(m) && mb_preprocess(m) && mb_finish(m)) mb_fail(m,ABI);
  if(ctx.flipped!=1) {
    m->res.why=OK;
    mb_fail(m,ABI);
  }
  m->io=&mb_system;
  return mb_publish(m,1,2,&r);
}
static int run_att_reject(char **row) {
  const unsigned v[6]={3,2,2,1,2,4};
  Child c[3]={0};
  unsigned char meta[48]={0},pub[240]={0},share[3][16]={{0}};
  unsigned ports[4]={0};
  char path[1024]={0},hex[97],sid[65],pdir[1024]={0},rec[2][1040]={{0}};
  int fds[16],fd=-1,created=0,rc=2;
  uint64_t start;
  for(unsigned i=0;i<16;i++) fds[i]=-1;
  for(unsigned i=0;i<3;i++) c[i].out.fd=c[i].err.fd=-1;
  if(!mb_protect() || mb_system.now(NULL,&start) || !example(v) ||
     getentropy(meta,32) || !memcmp(meta,(unsigned char[32]){0},32)) return 2;
  fill_pub(pub,3,1,meta);
  share[0][0]=5; share[0][8]=10;
  share[1][0]=10; share[1][8]=5;
  share[2][0]=(unsigned char)(5u^0xau^v[0]);
  share[2][8]=(unsigned char)(0xau^5u^v[1]);
  fd=context_file(path);
  if(fd<0) goto done;
  created=1;
  if(!exact(fd,pub,sizeof pub,1) || !shut(&fd)) goto done;
  if(!make_priv_dir(pdir,sizeof pdir,"att") ||
     snprintf(rec[0],sizeof rec[0],"%s/rec0",pdir)<=0 ||
     snprintf(rec[1],sizeof rec[1],"%s/rec1",pdir)<=0) goto done;
  rc=reserve(fds,3,meta);
  for(unsigned i=0;i<16;i++) if(!shut(fds+i)) rc=2;
  if(rc) goto done;
  for(unsigned i=0;i<3;i++) ports[i]=mb_get(meta+32+4*i);
  for(unsigned j=0;j<48;j++) snprintf(hex+2*j,3,"%02x",(unsigned)meta[j]);
  memcpy(sid,hex,64); sid[64]=0;
  rc=2;
  if(!spawn_member(c,0,3,path,sid,ports,share[0],row,1,180000,rec[0]) ||
     !spawn_member(c+1,1,3,path,sid,ports,share[1],row,1,180000,rec[1]) ||
     !start_child(c+2,2,3,path,hex,share[2],"badatt")) goto done;
  mb_wipe(share,sizeof share);
  if(collect_until(c,3,start,1170)==1) {
    const char *want="member error reason=guest_reject detail=badCert stage=16 peer=- slot=- tag=6\n";
    if(err_exact(c,1,want) && err_exact(c+1,1,want) && err_exact(c+2,1,want) &&
       empty_regular(rec[0]) && empty_regular(rec[1])) rc=0;
  }
  if(rc) for(unsigned i=0;i<3;i++)
    fprintf(stderr,"att-reject member %u wait=%d out=%zu err=%zu\n",
            i,c[i].status,c[i].out.len,c[i].err.len);
done:
  mb_wipe(share,sizeof share);
  for(unsigned i=0;i<16;i++) if(!shut(fds+i)) rc=2;
  if(!finish_children(c,3)) rc=2;
  if(!finish_file(&fd,created,path)) rc=2;
  if(*pdir) {
    for(unsigned i=0;i<2;i++) if(unlink(rec[i]) && errno!=ENOENT) rc=2;
    if(rmdir(pdir) && errno!=ENOENT) rc=2;
  }
  if(!rc) printf("member att-reject n=3 pf=1 guest_reject badCert 1 tag=6\n");
  return ferror(stdout)?2:rc;
}
static int run_split_tiny(char **row) {
  Child c[2]={0};
  unsigned char meta[48]={0},pub[240]={0},share[2][16]={{0}};
  unsigned ports[4]={0};
  char path[1024]={0},sid[65];
  int fds[4]={-1,-1,-1,-1},fd=-1,created=0,rc=2;
  uint64_t start;
  c[0].out.fd=c[0].err.fd=c[1].out.fd=c[1].err.fd=-1;
  if(!mb_protect() || mb_system.now(NULL,&start) || !oracle(55,1) ||
     getentropy(meta,32) || !memcmp(meta,(unsigned char[32]){0},32)) return 2;
  fill_pub(pub,2,0,meta);
  /* Varied split: party 0 owns o=1, party 1 owns m=1. */
  share[0][0]=1; share[0][8]=0;
  share[1][0]=0; share[1][8]=1;
  fd=context_file(path);
  if(fd<0) goto done;
  created=1;
  if(!exact(fd,pub,sizeof pub,1) || !shut(&fd)) goto done;
  rc=reserve(fds,2,meta);
  for(unsigned i=0;i<4;i++) if(!shut(fds+i)) rc=2;
  if(rc) goto done;
  ports[0]=mb_get(meta+32); ports[1]=mb_get(meta+36);
  for(unsigned i=0;i<32;i++) snprintf(sid+2*i,3,"%02x",(unsigned)meta[i]);
  rc=2;
  if(!spawn_member(c,0,2,path,sid,ports,share[0],row,0,180000,NULL) ||
     !spawn_member(c+1,1,2,path,sid,ports,share[1],row,0,180000,NULL)) goto done;
  mb_wipe(share,sizeof share);
  if(collect_until(c,2,start,870)==1) rc=public_result(c,2,1);
done:
  mb_wipe(share,sizeof share);
  for(unsigned i=0;i<4;i++) if(!shut(fds+i)) rc=2;
  if(!finish_children(c,2)) rc=2;
  if(!finish_file(&fd,created,path)) rc=2;
  if(!rc) printf("member split-tiny n=2 pf=0 clear=1 signed=2 settle=na\n");
  return ferror(stdout)?2:rc;
}
static int collision_control(void) {
  int blocker=-1,fds[2]={-1,-1};
  struct sockaddr_in a={0};
  socklen_t len=sizeof a;
  unsigned port=0;
  blocker=socket(AF_INET,SOCK_STREAM,0);
  EXPECT(blocker>=0);
  a.sin_family=AF_INET; a.sin_addr.s_addr=htonl(0x7f000001u); a.sin_port=0;
  EXPECT(!bind(blocker,(struct sockaddr *)&a,sizeof a));
  EXPECT(!getsockname(blocker,(struct sockaddr *)&a,&len));
  port=ntohs(a.sin_port);
  EXPECT(port>=1);
  if(port<65535) {
    EXPECT(reserve_at(fds,2,port)==75);
    EXPECT(fds[0]==-1 && fds[1]==-1);
  }
  if(port>1) {
    EXPECT(reserve_at(fds,2,port-1)==75);
    EXPECT(fds[0]==-1 && fds[1]==-1);
  }
  EXPECT(shut(&blocker));
  return 0;
}
static int faults_control(void) {
  Child c;
  const char *g07="member error reason=lost_link detail=refused stage=0 peer=1 slot=0 tag=-\n";
  const char *g11="member error reason=guest_reject detail=badShare stage=7 peer=0 slot=8 tag=1\n";
  const char *eof7="member error reason=lost_link detail=eof stage=7 peer=1 slot=259 tag=-\n";
  const char *rst7="member error reason=lost_link detail=reset stage=7 peer=1 slot=8 tag=-\n";
  const char *pip7="member error reason=lost_link detail=pipe stage=7 peer=1 slot=259 tag=-\n";
  const char *bad7="member error reason=lost_link detail=refused stage=7 peer=1 slot=8 tag=-\n";
  verdict(&c,0,4,g07);
  EXPECT(err_exact(&c,4,g07) && !err_exact(&c,5,g07));
  c.out.len=1;
  EXPECT(!err_exact(&c,4,g07));
  c.out.len=0; c.err.bytes[0]^=1;
  EXPECT(!err_exact(&c,4,g07));
  verdict(&c,1,1,g11);
  EXPECT(err_exact(&c,1,g11) && !secondary_loss(&c,7,0,8,259));
  c.status=SIGTERM;
  EXPECT(!err_exact(&c,1,g11));
  verdict(&c,0,4,eof7);
  EXPECT(secondary_loss(&c,7,1,8,259) && !secondary_loss(&c,7,1,8,8));
  verdict(&c,0,4,rst7);
  EXPECT(secondary_loss(&c,7,1,8,259) && !secondary_loss(&c,7,0,8,259));
  verdict(&c,0,4,pip7);
  EXPECT(secondary_loss(&c,7,1,8,259) && !secondary_loss(&c,6,1,8,259));
  verdict(&c,0,4,bad7);
  EXPECT(!secondary_loss(&c,7,1,8,259));
  verdict(&c,0,2,"member error reason=bad_config detail=listen stage=0 peer=0 slot=0 tag=-\n");
  EXPECT(!secondary_loss(&c,0,0,0,0) && !err_exact(&c,75,"member error reason=bad_config detail=listen stage=0 peer=0 slot=0 tag=-\n"));
  return 0;
}
/* Require the exact new directory. A second launch must leave the
   first one's files alone, even on its own failure cleanup path. */
static int capture_control(void) {
  const char *dir=getenv("MEMBER_CAPTURE");
  Evidence a={0},b={0};
  struct stat st;
  unsigned char marker=37,readback=0;
  EXPECT(dir && *dir && evidence_start(&a));
  EXPECT(!strcmp(a.dir,dir) && !lstat(dir,&st) && S_ISDIR(st.st_mode));
  EXPECT(st.st_uid==geteuid() && (st.st_mode&0777)==0700);
  EXPECT(public_file(a.file[0],&marker,1,1));
  EXPECT(!evidence_start(&b) && !*b.dir && evidence_end(&b,0));
  EXPECT(public_file(a.file[0],&readback,1,0) && readback==marker);
  EXPECT(evidence_end(&a,0) && lstat(dir,&st)<0 && errno==ENOENT);
  EXPECT(!unsetenv("MEMBER_CAPTURE") && !evidence_start(&b) && !*b.dir);
  EXPECT(!setenv("MEMBER_CAPTURE","",1) && !evidence_start(&b) && !*b.dir);
  return 0;
}
/* The cleanup paths use a nonempty name as proof of ownership. Force
   both a failed mkdir and an early failure before it can be called. */
static int ownership_control(void) {
  char file[1024],dir[1024]={0},tag[16];
  EXPECT(tmp_path(file,sizeof file,"ownXXXXXX"));
  int fd=mkstemp(file);
  EXPECT(fd>=0 && !close(fd));
  EXPECT(snprintf(tag,sizeof tag,"%s/x",file+strlen(file)-9)>0);
  int made=make_priv_dir(dir,sizeof dir,tag);
  EXPECT(!unlink(file));
  EXPECT(!made && !*dir);
  EXPECT(!make_priv_dir(dir,12,"abt") && !*dir);
  EXPECT(make_priv_dir(dir,sizeof dir,"att") && *dir && !rmdir(dir));
  return 0;
}
static int control(char *mode) {
  Child c[2]={0};
  unsigned char input[16];
  uint64_t start;
  int status=1,extra=-1;
  if(!mb_protect() || mb_system.now(NULL,&start)) return 2;
  if(!strcmp(mode,"decisions")) return decisions();
  if(!strcmp(mode,"observations")) return observations();
  if(!strcmp(mode,"capture")) return capture_control();
  if(!strcmp(mode,"ownership")) return ownership_control();
  if(!strcmp(mode,"collision")) return collision_control();
  if(!strcmp(mode,"faults")) return faults_control();
  for(unsigned i=0;i<2;i++) c[i].out.fd=c[i].err.fd=-1;
  extra=open("/dev/null",O_RDONLY);
  if(extra<3) goto cleanup;
  for(unsigned i=0;i<2;i++) {
    for(unsigned j=0;j<16;j++) input[j]=(unsigned char)(17*i+j);
    if(!spawn(c+i,i,2,"@probe",mode,input)) goto cleanup;
    if(!i && !strcmp(mode,"partial")) {
      if(c[0].pid>0 && c[1].pid==0 && assess(c,2)==1) status=0;
      goto cleanup;
    }
  }
  if(!strcmp(mode,"timeout")) start-=UINT64_C(1150000000000);
  int collected=collect(c,2,start);
  if(collected<=0) {
    if(!strcmp(mode,"timeout") && collected!=-1) goto cleanup;
    if(!strcmp(mode,"timeout") || !strcmp(mode,"overflow") || !strcmp(mode,"signal")) {
      if(!strcmp(mode,"overflow") && c[0].err.len!=BOUND && c[1].err.len!=BOUND) goto cleanup;
      if(!strcmp(mode,"signal") &&
         !((WIFSIGNALED(c[0].status) && WTERMSIG(c[0].status)==SIGKILL) ||
           (WIFSIGNALED(c[1].status) && WTERMSIG(c[1].status)==SIGKILL))) goto cleanup;
      status=0;
    }
    goto cleanup;
  }
  if(strcmp(mode,"pipes")) goto cleanup;
  for(unsigned i=0;i<2;i++) {
    if(c[i].pid || c[i].status || c[i].out.len!=BOUND-1 || c[i].err.len!=BOUND-1 ||
       c[i].out.fd!=-1 || c[i].err.fd!=-1) goto cleanup;
    for(unsigned j=0;j<BOUND-1;j++)
      if(c[i].out.bytes[j]!=(char)('a'+i) || c[i].err.bytes[j]!=(char)('A'+i)) goto cleanup;
  }
  status=0;
cleanup:
  mb_wipe(input,sizeof input);
  if(!shut(&extra)) status=1;
  if(!finish_children(c,2)) status=1;
  for(unsigned i=0;i<2;i++)
    if(c[i].pid || c[i].out.fd!=-1 || c[i].err.fd!=-1) status=1;
  return status;
}
#undef EXPECT
int main(int argc,char **argv) {
  if(argc==8 && getpid()==getpgrp() && !strcmp(argv[1],"live") &&
     !strcmp(argv[7],"test/bristol")) {
    if(!strcmp(argv[2],"G02")) return launch(2,1,1,argv+2);
    if(!strcmp(argv[2],"G03")) return launch(3,1,1,argv+2);
    if(!strcmp(argv[2],"G04")) return launch(4,1,1,argv+2);
    if(!strcmp(argv[2],"G05") || !strcmp(argv[2],"optout")) return launch(3,2,1,argv+2);
    if(!strcmp(argv[2],"G06")) return launch(2,1,0,argv+2);
    if(!strcmp(argv[2],"G07") || !strcmp(argv[2],"G08") || !strcmp(argv[2],"G09") ||
       !strcmp(argv[2],"G10") || !strcmp(argv[2],"G12") || !strcmp(argv[2],"abort-export") ||
       !strcmp(argv[2],"stress-eof") || !strcmp(argv[2],"stress-trunc") ||
       !strcmp(argv[2],"stress-dribble")) return run_scripted(argv[2],argv+2);
    if(!strcmp(argv[2],"G11") || !strcmp(argv[2],"stress-echo")) return run_relay(argv[2],argv+2);
    if(!strcmp(argv[2],"att-reject")) return run_att_reject(argv+2);
    if(!strcmp(argv[2],"split-tiny")) return run_split_tiny(argv+2);
    return 2;
  }
  if(argc==6 && !strcmp(argv[1],"badatt")) return badatt_worker(argc,argv);
  if(argc==6 && !strcmp(argv[1],"worker") && !strcmp(argv[4],"@probe"))
    return probe_worker(argv[5],(unsigned)atoi(argv[2]));
  if(argc==3 && getpid()==getpgrp() && !strcmp(argv[1],"control")) return control(argv[2]);
  if(argc==6 && !strcmp(argv[1],"settle")) return worker(argc,argv);
  if(argc==2 && getpid()==getpgrp() && !strcmp(argv[1],"filled")) return launch(2,2,1,NULL);
  if(argc>1 && (!strcmp(argv[1],"worker") || !strcmp(argv[1],"complete"))) return worker(argc,argv);
  if(argc==3 && getpid()==getpgrp() && !strcmp(argv[1],"signed") &&
     (!strcmp(argv[2],"0") || !strcmp(argv[2],"1")))
    return launch(2,1,(unsigned)(argv[2][0]-'0'),NULL);
  if(getpid()!=getpgrp() || argc!=2 || strlen(argv[1])!=1 ||
     argv[1][0]<'2' || argv[1][0]>'4') return 2;
  return launch((unsigned)(argv[1][0]-'0'),0,0,NULL);
}
