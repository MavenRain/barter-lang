static MbFrame frame(unsigned kind,unsigned from,unsigned to,unsigned slot,unsigned w) {
  MbFrame f={kind,from,to,from,kind<=READY?0:15,kind==HELLO?0:kind==READY?1:2,slot,0,0,w};
  return f;
}
static void frame_cases(void) {
  static const MbWhy bad[]={LENGTH,MAGIC,VERSION,KIND,SESSION,SESSION,SESSION,SESSION,
    SESSION,SESSION,SESSION,SESSION,SENDER,RECIPIENT,ORIGIN,STAGE,ORDER,SLOT,BATCH,CHUNK,COUNT};
  MbArgs a=args(3,1);
  MbFrame f=frame(CAST,1,0,PK,16);
  unsigned char b[160],want[148]={0};
  uint32_t w[16]={0x04030201,0x80000001},out[16];
  want[0]=144; memcpy(want+4,"BWM1",4); want[8]=1; want[12]=4;
  memcpy(want+16,a.sid,32); want[48]=want[56]=1; want[60]=15; want[64]=2;
  want[68]=6; want[69]=1; want[80]=16;
  memcpy(want+84,"\1\2\3\4\1\0\0\200",8);
  MUST(mb_header(&a,&f,b,sizeof b,w)==148 && !memcmp(b,want,148));
  MUST(mb_parse(&a,&f,b,148,out)==OK && !memcmp(out,w,sizeof w));
  for(unsigned i=0;i<ELEMS(bad);i++) {
    subcase=i; b[4*i]^=1;
    MUST(mb_parse(&a,&f,b,148,out)==bad[i]); b[4*i]^=1;
  }
  for(unsigned i=1;i<148;i++) { subcase=i; MUST(mb_parse(&a,&f,b,i,out)==TRUNCATED); }
  MUST(mb_parse(&a,&f,b,0,out)==END_LINK && mb_parse(&a,&f,b,149,out)==TRAILING);
  put32(b,148); MUST(mb_parse(&a,&f,b,148,out)==TRAILING);
  put32(b,140); MUST(mb_parse(&a,&f,b,148,out)==LENGTH);
  put32(b,UINT32_MAX); MUST(mb_parse(&a,&f,b,148,out)==LENGTH);
  put32(b,144); put32(b+80,UINT32_MAX);
  MUST(mb_parse(&a,&f,b,148,out)==COUNT);
  f=frame(READY,0,1,0,0);
  MUST(mb_header(&a,&f,b,sizeof b,NULL)==84 && mb_parse(&a,&f,b,84,NULL)==OK);
  f.kind=HELLO; MUST(!mb_header(&a,&f,b,sizeof b,NULL));
  f=frame(CAST,1,0,PK,0); MUST(!mb_header(&a,&f,b,sizeof b,NULL));
}
static unsigned char big[MB_FRAME+1];
static uint32_t words[MB_MAX],readback[MB_MAX];
MbWhy unit_wire_header(const MbArgs *,const MbFrame *,const unsigned char *);
static void frame_max(void) {
  MbArgs a=args(3,1);
  MbFrame f=frame(CAST,0,1,GS,MB_MAX); f.stage=12;
  words[MB_MAX-1]=UINT32_MAX;
  MUST(!mb_header(&a,&f,big,MB_FRAME-1,words));
  MUST(mb_header(&a,&f,big,MB_FRAME,words)==MB_FRAME &&
       mb_parse(&a,&f,big,MB_FRAME,readback)==OK && !memcmp(words,readback,sizeof words));
  /* Isolate the decoder from prefix, schedule and output capacity checks. */
  MUST(unit_wire_header(&a,&f,big)==OK);
  subcase=65537;
  f.words++;
  put32(big,80+4*f.words);
  put32(big+80,f.words);
  MUST(unit_wire_header(&a,&f,big)==COUNT);
  MUST(!mb_header(&a,&f,big,sizeof big,words));
}
typedef struct {
  unsigned char data[MB_FRAME+2048];
  size_t n,pos,tx,split;
} Stream;
static Stream streams[4];
static int fault,chunk,first,hang,paused,maxio,mutate;
static size_t stop_at;
static int ready(void *ctx,struct pollfd *f,nfds_t n,int ms) {
  (void)ctx;
  MUST(ms>0 && ms<=50);
  if(first==1) { first++; errno=EINTR; return -1; }
  if(paused) { fake.signal=paused; return 0; }
  for(nfds_t i=0;i<n;i++) f[i].revents=(short)(f[i].events | (hang?POLLHUP:0));
  return (int)n;
}
static ssize_t consume(void *ctx,int fd,void *p,size_t n) {
  Stream *s=&streams[fd-100];
  (void)ctx;
  if(fault) { errno=fault; return -1; }
  if(first==2) { first++; errno=EAGAIN; return -1; }
  if(n>16384) maxio++;
  if(n>s->n-s->pos) n=s->n-s->pos;
  if(s->pos<s->split && s->pos+n>s->split) n=s->split-s->pos;
  if(chunk && n>(size_t)chunk) n=(size_t)chunk;
  memcpy(p,s->data+s->pos,n); s->pos+=n;
  if(stop_at && s->pos==stop_at) fake.signal=SIGTERM;
  return (ssize_t)n;
}
static ssize_t produce(void *ctx,int fd,const void *p,size_t n) {
  Stream *s=&streams[fd-100];
  (void)ctx; (void)p;
  if(fault) { errno=fault; return -1; }
  if(first==2) { first++; errno=EINTR; return -1; }
  if(n>16384) maxio++;
  if(chunk && n>(size_t)chunk) n=(size_t)chunk;
  s->tx+=n;
  return (ssize_t)n;
}
static int stub_close(void *v,int fd) {
  (void)v; MUST(fd>=100 && fd<=103); fake.closes++; return 0;
}
static int stub_shutdown(void *v,int fd) {
  (void)v; (void)fd;
  if(mutate) { errno=EINVAL; return -1; }
  return 0;
}
static Member *links(unsigned n) {
  Member *m=owner(n,1);
  ops.poll=ready; ops.read=consume; ops.write=produce;
  ops.close=stub_close; ops.shutdown=stub_shutdown;
  fault=chunk=first=hang=paused=maxio=mutate=0;
  stop_at=0;
  memset(streams,0,sizeof streams);
  for(unsigned q=1;q<n;q++) {
    MUST(mb_attach(m,q,100+(int)q));
    m->link[q].sent=m->link[q].received=2;
  }
  return m;
}
static void enqueue(Member *m,MbFrame f,const uint32_t *values) {
  Stream *s=streams+f.from;
  int n=mb_header(&m->args,&f,s->data+s->n,sizeof s->data-s->n,values);
  MUST(n>0);
  s->n+=(unsigned)n;
}
static void pump_cases(void) {
  MbTransfer t[4]={0};
  uint32_t p[16]={1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
  Member *m=links(2);
  t[1].in=readback;
  for(unsigned k=1;k<148;k++) {
    MbFrame f=frame(CAST,1,0,PK,16);
    Stream *s=streams+1;
    subcase=k; s->n=s->pos=0; s->split=k; f.round=1+k;
    t[1].recv=f; enqueue(m,f,p);
    hang=1; first=1;
    MUST(mb_pump(m,t) && s->pos==148 && !memcmp(readback,p,sizeof p));
  }
  drop(m);
  for(unsigned k=0;k<6;k++) {
    m=links(2);
    t[1].recv=frame(CAST,1,0,PK,16); enqueue(m,t[1].recv,p);
    streams[1].n=(size_t[]){0,1,3,22,84,147}[k];
    MUST(!mb_pump(m,t) && m->res.why==(k?TRUNCATED:END_LINK));
    drop(m);
  }
  m=links(2); first=1; chunk=1;
  t[1].recv=frame(POINT,1,0,U,16384); t[1].recv.stage=2;
  t[1].send=t[1].recv; t[1].send.from=t[1].send.origin=0; t[1].send.to=1; t[1].out=words;
  enqueue(m,t[1].recv,words);
  MUST(mb_pump(m,t) && !maxio && streams[1].tx==65620 && streams[1].pos==65620);
  MUST(m->res.sent==65620 && m->res.received==65620);
  drop(m);
}
static void duplex_cases(void) {
  int s[2],sz=4096,status;
  pid_t child;
  MUST(!socketpair(AF_UNIX,SOCK_STREAM,0,s));
  for(unsigned i=0;i<2;i++) {
    MUST(!setsockopt(s[i],SOL_SOCKET,SO_SNDBUF,&sz,sizeof sz));
    MUST(!fcntl(s[i],F_SETFL,O_NONBLOCK));
  }
  fflush(stdout);
  child=fork(); MUST(child>=0);
  {
    unsigned me=child?0:1,peer=1-me;
    MbArgs a=args(2,1);
    MbTransfer t[4]={0};
    Member *m;
    a.me=me; a.timeout=5000;
    MUST(!close(s[peer]));
    MbResult startup;
    m=mb_start(&a,&startup);
    MUST(m && mb_deadline(m) && mb_attach(m,peer,s[me]));
    m->link[peer].sent=m->link[peer].received=2;
    t[peer].send=frame(POINT,me,peer,B2,35840); t[peer].send.stage=1;
    t[peer].recv=frame(POINT,peer,me,B2,35840); t[peer].recv.stage=1;
    t[peer].in=readback; t[peer].out=words;
    for(unsigned j=0;j<35840;j++) words[j]=2*j+me;
    MUST(mb_pump(m,t) && mb_terminal(m));
    for(unsigned j=0;j<35840;j++) MUST(readback[j]==2*j+peer);
    drop(m);
    MUST(fcntl(s[me],F_GETFD)==-1 && errno==EBADF);
  }
  if(!child) _exit(0);
  MUST(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
  MUST(waitpid(-1,&status,WNOHANG)==-1 && errno==ECHILD);
}
/* The first frame is valid. A later peer fails after its last payload
   byte was withheld. Neither destination has been released to the caller. */
static void pending_cases(void) {
  Member *m=links(3);
  uint32_t saved[2][16],in[2][16],p[16]={9};
  MbTransfer t[4]={0};
  memset(in,0xac,sizeof in); memcpy(saved,in,sizeof in);
  for(unsigned q=1;q<3;q++) {
    t[q].recv=frame(CAST,q,0,PK,16);
    t[q].in=in[q-1]; enqueue(m,t[q].recv,p);
  }
  streams[2].n--;
  MUST(!mb_pump(m,t) && m->res.why==TRUNCATED && m->res.peer==2);
  MUST(!memcmp(saved,in,sizeof in));
  for(unsigned q=1;q<3;q++) MUST(zeros(m->link[q].rx,MB_FRAME));
  drop(m);
}
/* Exercise setup frames on the same staged receive path as data.
   Each differing word must stop release to both destinations. */
static void setup_frames(void) {
  for(unsigned k=0;k<=60;k++) {
    Member *m=links(3);
    MbTransfer t[4]={0};
    uint32_t dst[2][60]={{0}};
    unsigned char pub[MB_CTX];
    subcase=k;
    context(pub,&m->args);
    MUST(mb_public(m,pub,sizeof pub));
    for(unsigned q=1;q<3;q++) {
      m->link[q].sent=m->link[q].received=0;
      t[q].recv=frame(HELLO,q,0,0,60);
      t[q].send=frame(HELLO,0,q,0,60);
      t[q].in=dst[q-1]; t[q].out=m->pub;
      enqueue(m,t[q].recv,m->pub);
      enqueue(m,frame(READY,q,0,0,0),NULL);
    }
    if(k<60) streams[2].data[84+4*k]^=1;
    MUST(mb_pump(m,t)==(k==60));
    for(unsigned q=1;q<3;q++)
      MUST(streams[q].pos==324 && streams[q].tx==324 && zeros(m->link[q].rx,MB_FRAME));
    if(k<60) {
      MUST(m->res.why==CONTEXT && mb_code(m->res.why)==6 && m->res.peer==2 &&
           !m->res.stage && !m->res.slot && m->res.tag==MB_NONE && zeros(dst,sizeof dst));
      MUST(!mb_pump(m,t) && streams[2].tx==324 && streams[2].pos==324);
    } else {
      for(unsigned q=1;q<3;q++) {
        MUST(!memcmp(dst[q-1],m->pub,MB_CTX));
        t[q].recv=frame(READY,q,0,0,0);
        t[q].send=frame(READY,0,q,0,0);
        t[q].in=NULL; t[q].out=NULL;
      }
      MUST(mb_pump(m,t) && m->res.sent==816 && m->res.received==816);
      for(unsigned q=1;q<3;q++) MUST(m->link[q].received==2 && m->link[q].sent==2);
    }
    drop(m);
    MUST(fake.closes==2);
  }
}
static void order_cases(void) {
  MbTransfer t[4]={0};
  for(unsigned i=0;i<4;i++) {
    Member *m=links(2);
    MbFrame f=frame(CAST,1,0,PK,16);
    enqueue(m,f,words);
    t[1].recv=f; t[1].in=readback;
    subcase=i;
    f.round=3;
    enqueue(m,f,words);
    put32(streams[1].data+148+64,(uint32_t[]){3,2,4,UINT32_MAX}[i]);
    MUST(mb_pump(m,t) && streams[1].pos==148 && m->link[1].received==3);
    t[1].recv.round=3;
    MUST(mb_pump(m,t)==(i==0));
    if(i) MUST(m->res.why==ORDER && streams[1].pos==232);
    drop(m);
  }
  {
    Member *m=links(2);
    m->link[1].received=t[1].recv.round=UINT32_MAX;
    MUST(!mb_pump(m,t) && !streams[1].pos);
    drop(m);
  }
}
static void identity_cases(void) {
  MbArgs a=args(4,1);
  MbFrame f=frame(POINT,1,0,CH,8); f.stage=2;
  for(unsigned i=0;i<4;i++) {
    a.me=i;
    for(unsigned j=0;j<4;j++)
      MUST(mb_port(&a,j)==(i==j?0:i<j?a.port[j]+i:a.port[i]+j));
  }
  a.me=0;
  f.origin=2; MUST(!mb_header(&a,&f,big,sizeof big,words));
  f.origin=1; f.to=1; MUST(!mb_header(&a,&f,big,sizeof big,words));
  f.to=MB_NONE; MUST(!mb_header(&a,&f,big,sizeof big,words));
  f.to=0; f.kind=ECHO; MUST(!mb_header(&a,&f,big,sizeof big,words));
  f=frame(CAST,1,0,PK,16); f.stage=1;
  MUST(!mb_header(&a,&f,big,sizeof big,words));
  for(unsigned i=0;i<16;i++)
    MUST(mb_retry(i,0)==(i<4?(20u<<i):250u) && !mb_retry(i,1));
}
static void feed_broadcast(Member *m,unsigned slot,unsigned count,unsigned change) {
  for(unsigned q=1;q<m->args.n;q++) {
    uint32_t x[24]={0};
    MbFrame f=frame(CAST,q,0,slot,count);
    f.round=m->link[q].received;
    f.stage=(slot==CM || slot==REVEAL)?6:slot==DONE?17:slot==RESULT?14:slot==FILL?16:15;
    if(slot==CM || slot==REVEAL) f.batch=2;
    if(slot==PK) x[0]=q;
    if(change==1 && q==1) x[0]^=1;
    enqueue(m,f,x);
    f.kind=ECHO;
    for(unsigned r=0;r<m->args.n;r++) {
      f.round++; f.origin=r;
      x[0]=slot==PK?r:0;
      if((change==2 && r==0 && q==1) || (change==3 && r==1)) x[0]^=1;
      enqueue(m,f,x);
    }
  }
}
static void broadcast_cases(void) {
  for(unsigned n=2;n<=4;n++) for(unsigned i=0;i<4;i++) {
    Member *m=links(n);
    MbRound r={15,PK,0,0,1,16};
    uint32_t mine[16]={0};
    subcase=n*10+i;
    feed_broadcast(m,PK,16,i);
    MUST(mb_broadcast(m,&r,mine)==(i==0));
    if(i) MUST(m->res.why==BAD_ECHO);
    else for(unsigned q=1;q<n;q++) {
      MUST(m->cast->origin[q][0]==q && streams[q].tx==148*(1+n) &&
           m->link[q].received==3+n && m->link[q].sent==3+n);
    }
    drop(m);
  }
}
/* Consistent echoes still require value checks. */
static void bad_values(void) {
  const unsigned slots[]={PK,RESULT,INPUT,OPEN,GC};
  const unsigned stages[]={15,14,13,7,12};
  for(unsigned i=0;i<ELEMS(slots);i++) {
    Member *m=links(2);
    uint32_t local[16]={0},remote[16]={0};
    unsigned w=i==0?16:i==1?1:4;
    MbRound r={stages[i],slots[i],0,0,1,w};
    MbFrame f=frame(CAST,1,0,r.slot,w);
    subcase=i;
    if(i) remote[w-1]=i<3?2:1;
    f.stage=r.stage;
    enqueue(m,f,remote);
    f.kind=ECHO; f.round++; f.origin=0; enqueue(m,f,local);
    f.round++; f.origin=1; enqueue(m,f,remote);
    MUST(!mb_broadcast(m,&r,local) && m->res.why==VALUE && m->res.peer==1);
    MUST(m->res.stage==r.stage && m->res.slot==r.slot && m->res.tag==MB_NONE);
    MUST(!m->collected && !m->agreed && zeros(m->cast,sizeof *m->cast));
    MUST(streams[1].pos==streams[1].n && streams[1].tx==streams[1].n);
    drop(m);
  }
}
static void barrier_cases(void) {
  Member *m=links(3);
  uint32_t x[24]={0};
  MbRound r={6,REVEAL,2,0,1,12};
  MUST(!mb_broadcast(m,&r,x) && !streams[1].tx);
  clear_reason(m);
  r.slot=CM; r.words=8;
  feed_broadcast(m,CM,8,0);
  MUST(mb_broadcast(m,&r,x));
  r.slot=REVEAL; r.words=12; r.batch=1;
  MUST(!mb_broadcast(m,&r,x) && streams[1].tx==464);
  drop(m);
  m=links(2);
  r=(MbRound){17,DONE,0,0,1,4};
  MUST(!mb_broadcast(m,&r,x) && !streams[1].tx);
  drop(m);
  m=links(2);
  r=(MbRound){14,RESULT,0,0,1,1};
  feed_broadcast(m,RESULT,1,0); x[0]=1;
  /* Echo of local 1 must match, then equality of the two origins fails. */
  streams[1].data[88+84]=1;
  MUST(!mb_broadcast(m,&r,x) && m->res.why==VALUE);
  drop(m);
}
static void feed_done(Member *m,const uint32_t d[4]) {
  MbRound r={17,DONE,0,0,1,4};
  for(unsigned i=1;i<m->args.n;i++) {
    MbFrame f=frame(CAST,i,0,DONE,4);
    f.stage=17; f.round=m->link[i].received;
    enqueue(m,f,d);
    for(unsigned j=0;j<m->args.n;j++) {
      f.kind=ECHO; f.round++; f.origin=j;
      enqueue(m,f,d);
    }
  }
  MUST(mb_broadcast(m,&r,d));
}
static void unsigned_done(void) {
  uint32_t d[4]={0,1,0,NA};
  MbRound r={17,DONE,0,0,1,4};
  Member *m=links(2);
  m->args.module[MB_FILL]=NULL;
  MUST(!mb_broadcast(m,&r,d) && m->res.why==ABI && !streams[1].tx);
  drop(m);
  for(unsigned n=2;n<=4;n++) {
    uint32_t x[24]={0};
    MbRound pk={15,PK,0,0,1,16},att={15,ATT,0,0,1,24};
    m=links(n);
    m->args.module[MB_FILL]=NULL;
    feed_broadcast(m,PK,16,0);
    MUST(mb_broadcast(m,&pk,x));
    feed_broadcast(m,ATT,24,0);
    MUST(mb_broadcast(m,&att,x));
    for(unsigned j=0;j<n;j++) MUST(m->rows[j].key[0]==j);
    feed_done(m,d);
    MUST(mb_terminal(m) && mb_confirm(m,d));
    drop(m);
  }
}
static void replay_barrier(void) {
  Member *m=links(2);
  uint32_t x[24]={0};
  MbRound cm={6,CM,2,0,1,8},op={6,REVEAL,2,0,1,12};
  size_t sent;
  feed_broadcast(m,CM,8,0);
  MUST(mb_broadcast(m,&cm,x));
  feed_broadcast(m,REVEAL,12,0);
  MUST(mb_broadcast(m,&op,x));
  sent=streams[1].tx;
  feed_broadcast(m,CM,8,0);
  MUST(!mb_broadcast(m,&cm,x) && m->res.why==ABI && streams[1].tx==sent);
  drop(m);
}
/* Model only the public barrier and already verified guest openings.
   Distinct origin words make the echo order observable at every step. */
static void counter_sequence(void) {
  static const unsigned counters[]={0,2,1};
  for(unsigned n=2;n<=4;n++) for(unsigned stop=0;stop<3;stop++) {
    Member *m=links(n);
    uint32_t value[4][28]={{0}};
    size_t sent=0;
    subcase=10*n+stop;
    for(unsigned q=0;q<n;q++) for(unsigned j=0;j<28;j++)
      value[q][j]=(q+1)*100+j;
    for(unsigned i=0;i<3;i++) {
      unsigned ctr=counters[i],k=i==0?8:i==1?4:4+4*n;
      for(unsigned op=0;op<2;op++) {
        MbRound r={i?6:5,op?REVEAL:CM,ctr,0,1,op?k+8:8};
        if(i==2 && !op && stop==1) {
          MUST(!mb_broadcast(m,&r,value[0]) && m->res.why==ABI);
          break;
        }
        for(unsigned q=1;q<n;q++) {
          MbFrame f=frame(CAST,q,0,r.slot,r.words);
          f.stage=r.stage; f.batch=ctr; f.round=2+(2*i+op)*(1+n);
          enqueue(m,f,value[q]);
          f.kind=ECHO;
          for(unsigned j=0;j<n;j++) {
            f.origin=j; f.round++;
            enqueue(m,f,value[j]);
          }
        }
        MUST(mb_broadcast(m,&r,value[0]));
        sent+=(1+n)*(84+4*r.words);
        for(unsigned q=0;q<n;q++)
          MUST(!memcmp(m->cast->origin[q],value[q],r.words*4));
      }
      if(i==2 && stop==1) break;
      if(i) for(unsigned q=0;q<n;q++) {
        if(i==1 && stop==1 && q==n-1) break;
        if(i==2 && stop==2 && q==n-1) {
          value[q][3]^=1;
          MUST(!mb_open_c(m,q,value[q],k) && m->res.why==CHECK);
          value[q][3]^=1;
          MUST(!mb_open_c(m,q,value[q],k) && m->res.why==CHECK);
        } else MUST(mb_open_c(m,q,value[q],k));
      }
    }
    for(unsigned q=1;q<n;q++)
      MUST(streams[q].tx==sent && streams[q].pos==streams[q].n);
    if(!stop) MUST(m->revealed==7 && !m->committed &&
                   (unsigned)m->opened==17*((1u<<n)-1));
    drop(m);
  }
}
static void signature_order(void) {
  for(unsigned i=0;i<5;i++) {
    Member *m=links(3);
    uint32_t x[24]={0};
    MbRound pk={15,PK,0,0,1,16},att={15,ATT,0,0,1,24},fill={16,FILL,0,0,1,24};
    size_t sent;
    subcase=i;
    m->pub[59]=1;
    if(i) {
      feed_broadcast(m,PK,16,0);
      MUST(mb_broadcast(m,&pk,x));
    }
    if(i>=3) {
      feed_broadcast(m,ATT,24,0);
      MUST(mb_broadcast(m,&att,x));
    }
    if(i==4) {
      feed_broadcast(m,FILL,24,0);
      MUST(mb_broadcast(m,&fill,x));
    }
    sent=streams[1].tx;
    MUST(!mb_broadcast(m,i==1?&pk:i==2 || i==4?&fill:&att,x));
    MUST(m->res.why==ABI && streams[1].tx==sent);
    drop(m);
  }
}
static void public_rows(Member *,unsigned char *);
static void completion_cases(void) {
  for(unsigned i=0;i<8;i++) {
    uint32_t d[4]={1,1,1,FILLED};
    MbRound r={17,DONE,0,0,1,4};
    Member *m=links(2);
    unsigned char keys[256];
    public_rows(m,keys);
    MUST(m->pub[59]==1 && m->res.bit==1 && m->res.outcome==FILLED);
    m->checked=i!=1;
    subcase=i;
    if(i==1) MUST(!mb_broadcast(m,&r,d) && m->res.why==ABI && !streams[1].tx);
    if(i>=2) feed_done(m,d);
    if(i>=3) {
      if(i==3) streams[1].n++;
      MUST(mb_terminal(m)==(i!=3));
    }
    if(i==4) fake.signal=SIGINT;
    if(i==5) fake.now=m->deadline;
    if(i==6) d[2]=0;
    MUST(mb_confirm(m,d)==(i==7));
    MUST(m->res.why==((MbWhy[]){ABI,ABI,ABI,TRAILING,INTERRUPT,ROUND,ABI,OK})[i]);
    if(i==7) MUST(!mb_confirm(m,d) && m->res.why==ABI);
    drop(m);
  }
}
static void transfer_stops(void) {
  for(unsigned i=0;i<4;i++) {
    Member *m=links(2);
    MbRound r={15,PK,0,0,1,16};
    uint32_t mine[16]={0};
    subcase=i;
    feed_broadcast(m,PK,16,0);
    stop_at=(size_t[]){85,148+85,296+85,444}[i];
    chunk=1;
    MUST(!mb_broadcast(m,&r,mine) && m->res.why==TERMINATE);
    MUST(streams[1].pos==stop_at && zeros(m->link[1].rx,MB_FRAME));
    MUST(zeros(m->cast,sizeof *m->cast));
    drop(m); MUST(fake.closes==1);
  }
}
