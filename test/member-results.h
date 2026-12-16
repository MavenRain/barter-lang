static unsigned char exported[MB_RECORD],streamout[2][256];
static size_t written,used[2];
static unsigned inject;
static int output_close(void *v,int fd) {
  if(fd==101) return stub_close(v,fd);
  return close_fd(v,fd);
}
static ssize_t report_write(void *v,int fd,const void *p,size_t n) {
  Fake *f=v;
  MUST(f->live==0);
  if(fd==1 || fd==2) {
    MUST(used[fd-1]+n<256);
    if(fd==1 && n && inject==10) fake.signal=SIGINT;
    if(fd==1 && n && inject==11) fake.clock_error=1;
    if(fd==1 && n && inject==12) fake.now=UINT64_MAX;
    if((inject==5 && fd==1) || (inject==6 && fd==2)) { errno=EIO; return -1; }
    memcpy(streamout[fd-1]+used[fd-1],p,n); used[fd-1]+=n;
    return (ssize_t)n;
  }
  MUST(fd>=3 && written+n<=MB_RECORD);
  if(inject==1) { inject=0; errno=EINTR; return -1; }
  if(inject==2 && written) { errno=ENOSPC; return -1; }
  if(inject==3) return 0;
  if(inject==7) fake.signal=SIGTERM;
  if(n>37) n=37;
  memcpy(exported+written,p,n); written+=n;
  return (ssize_t)n;
}
static void last_write(void) {
  for(unsigned i=10;i<=12;i++) {
    Member *m=links(2);
    unsigned char keys[256];
    MbResult r;
    uint32_t done[4]={1,1,1,FILLED};
    subcase=i;
    public_rows(m,keys);
    m->res.stats=i==11;
    feed_done(m,done);
    MUST(mb_terminal(m) && mb_confirm(m,done));
    ops.write=report_write;
    inject=i; used[0]=used[1]=0;
    memset(streamout,0,sizeof streamout);
    MUST(mb_publish(m,1,2,&r)==(i==10?130:3));
    MUST(r.why==(i==10?INTERRUPT:i==11?SYSTEM:OUTPUT));
    MUST(!fake.live && !strstr((char *)streamout[1],"stats"));
  }
  inject=0;
}
static int nonblock_seen;
static ssize_t observe_pipe(void *v,int fd,const void *p,size_t n) {
  MUST(!((Fake *)v)->live);
  if(n && (fcntl(fd,F_GETFL)&O_NONBLOCK)) nonblock_seen++;
  return write(fd,p,n);
}
static void broken_output(void) {
  int f[2],e[2],original;
  char line[160]={0};
  MbResult r;
  Member *m=links(2);
  unsigned char keys[256];
  uint32_t done[4]={1,1,1,FILLED};
  public_rows(m,keys);
  feed_done(m,done);
  MUST(mb_terminal(m) && mb_confirm(m,done));
  MUST(!pipe(f) && !pipe(e) && !close(f[0]));
  original=fcntl(f[1],F_GETFL);
  nonblock_seen=0;
  ops.write=observe_pipe;
  MUST(mb_publish(m,f[1],e[1],&r)==3 && r.why==OUTPUT);
  MUST(original==fcntl(f[1],F_GETFL) && !close(f[1]) && !close(e[1]));
  MUST(read(e[0],line,sizeof line-1)>0 && !close(e[0]));
  MUST(nonblock_seen && strstr(line,"member error reason=host_halt detail=output "));
}
static Member *completed(void) {
  unsigned char keys[256];
  uint32_t done[4]={1,1,1,FILLED};
  Member *m=links(2);
  public_rows(m,keys);
  feed_done(m,done);
  MUST(mb_terminal(m) && mb_confirm(m,done));
  ops.close=output_close;
  ops.write=report_write;
  inject=0; written=used[0]=used[1]=0;
  memset(streamout,0,sizeof streamout);
  return m;
}
static unsigned polls;
static int blocked_poll(void *v,struct pollfd *p,nfds_t n,int ms) {
  Fake *f=v;
  MUST(!f->live && n==1 && p->events==POLLOUT && ms>0 && ms<=50);
  int r=poll(p,n,1);
  if(r>0) return r;
  MUST(!r);
  polls++;
  f->now+=(uint64_t)ms*1000000;
  return 0;
}
static void full_pipe(void) {
  for(unsigned stats=0;stats<=1;stats++) {
    int f[2],e[2],fl,other,prepared,after;
    unsigned char block[4096]={0};
    char line[160]={0};
    Member *m=completed();
    MbResult r;
    ssize_t nr;
    subcase=stats;
    m->res.stats=(int)stats;
    MUST(!pipe(f) && !pipe(e));
    /* Establish the blocking writer's flags after a real write, before
       changing any flags. Darwin also tracks the first successful write. */
    MUST(!(fcntl(f[1],F_GETFL)&O_NONBLOCK) && write(f[1],block,1)==1);
    other=dup(f[1]); fl=fcntl(f[1],F_GETFL);
    MUST(other>=3 && fl>=0 && !(fl&O_NONBLOCK) && !fcntl(f[1],F_SETFL,fl|O_NONBLOCK));
    while(write(f[1],block,sizeof block)>0) {}
    while(write(f[1],block,1)>0) {}
    MUST((errno==EAGAIN || errno==EWOULDBLOCK) && !fcntl(f[1],F_SETFL,fl));
    prepared=fcntl(other,F_GETFL);
    polls=0; nonblock_seen=0;
    ops.write=observe_pipe; ops.poll=blocked_poll;
    int rc=mb_publish(m,stats?e[1]:f[1],stats?f[1]:e[1],&r);
    MUST(!fake.live);
    after=fcntl(other,F_GETFL);
    if(fl!=prepared || fl!=after) fprintf(stderr,
        "pipe flags original=%x prepared=%x after=%x writer=%x errno=%d polls=%u rc=%d\n",
        fl,prepared,after,fcntl(f[1],F_GETFL),errno,polls,rc);
    MUST(fl==prepared && fl==after);
    MUST(!close(other));
    MUST(!close(f[1]) && !close(f[0]) && !close(e[1]));
    nr=read(e[0],line,sizeof line-1);
    MUST(!close(e[0]) && rc==3 && r.why==OUTPUT && polls==1);
    if(stats) MUST(!nr);
    else MUST(nonblock_seen && nr>0 && !strcmp(line,
        "member error reason=host_halt detail=output stage=17 peer=- slot=264 tag=-\n"));
  }
}
static int poll_fault;
static int fail_wait(void *v,struct pollfd *p,nfds_t n,int ms) {
  Fake *f=v;
  MUST(!f->live && n==1 && ms>0 && ms<=50);
  polls++;
  if(poll_fault==1) f->signal=SIGTERM;
  if(poll_fault==2) f->clock_error=1;
  if(poll_fault==3) f->now=UINT64_MAX;
  p->revents=POLLHUP;
  return 1;
}
static ssize_t wait_write(void *v,int fd,const void *p,size_t n) {
  if(fd==1 && n) { errno=EAGAIN; return -1; }
  return report_write(v,fd,p,n);
}
static void report_poll(void) {
  for(poll_fault=0;poll_fault<4;poll_fault++) {
    Member *m=completed();
    MbResult r;
    subcase=(unsigned)poll_fault; polls=0;
    ops.write=wait_write; ops.poll=fail_wait;
    int rc=mb_publish(m,1,2,&r);
    MUST(!fake.live && polls==1 && !used[0] && used[1]);
    MUST(rc==(poll_fault==1?143:3));
    MUST(r.why==(poll_fault==1?TERMINATE:poll_fault==2?SYSTEM:OUTPUT));
  }
}
static void publish_stat(void) {
  for(int i=0;i<4;i++) {
    Member *m=completed();
    char path[1024];
    MbResult r;
    int fd=m->export_fd=destination(path);
    subcase=(unsigned)i;
    unit_stat_error(i==3?fd:i);
    int rc=mb_publish(m,1,2,&r);
    unit_stat_error(-1);
    MUST(!fake.live && fake.closes==2 && !unlink(path));
    MUST(rc==3 && r.why==OUTPUT && !written && !used[0]);
    if(i==2 || i==3) MUST(!used[1]);
  }
}
static void published_state(void) {
  for(unsigned i=0;i<10;i++) {
    Member *m;
    MbResult r;
    subcase=i;
    if(i<4) {
      uint32_t done[4]={0,1,0,NA};
      m=links(2);
      m->args.module[MB_FILL]=NULL;
      m->collected=2;
      feed_done(m,done);
      if(i==0) { done[0]=m->res.bit=1; }
      MUST(mb_terminal(m));
      int ok=mb_confirm(m,done);
      if(i==0) { MUST(!ok && m->res.why==ABI); drop(m); continue; }
      MUST(ok);
      if(i==1) m->res.bit=1;
      if(i==2) m->rows[1].att[23]^=1;
      if(i==3) m->res.outcome=FILLED;
      ops.write=report_write;
      used[0]=used[1]=0;
    } else {
      m=completed();
      if(i==4) m->pub[59]=0;
      if(i==5) m->res.me=1;
      if(i==6) m->rows[1].key[15]^=1;
      if(i==7) m->pub[4]^=1;
      if(i==8) m->rows[0].fill[0]^=1;
      if(i==9) m->res.verify=1;
    }
    MUST(mb_publish(m,1,2,&r)==3 && r.why==ABI && !used[0] && used[1]);
    MUST(!fake.live);
  }
}
/* Reassemble all three signed columns from separate direct and echo
   frames. The test retains the independently observed keys for the
   reader. No live peers, forwarded buffers or private file inputs. */
static void collect_rows(Member *m,const MbRow rows[2]) {
  const unsigned slots[]={PK,ATT,FILL};
  for(unsigned i=0;i<3;i++) {
    unsigned w=i?24:16;
    MbRound r={i==2?16:15,slots[i],0,0,1,w};
    MbFrame f=frame(CAST,1,0,slots[i],w);
    const uint32_t *local=i==0?rows[0].key:i==1?rows[0].att:rows[0].fill;
    const uint32_t *remote=i==0?rows[1].key:i==1?rows[1].att:rows[1].fill;
    f.stage=r.stage; f.round=m->link[1].received;
    enqueue(m,f,remote);
    f.kind=ECHO; f.round++; f.origin=0;
    enqueue(m,f,local);
    f.round++; f.origin=1;
    enqueue(m,f,remote);
    MUST(mb_broadcast(m,&r,local));
    MUST(m->collected==i+1 && !m->checked);
  }
  MUST(!memcmp(m->rows,rows,2*sizeof *rows));
}
static void capture_result(Member *m,int code,const char *expected) {
  char line[192]={0};
  int out[2],err[2];
  MbResult r;
  MUST(!pipe(out) && !pipe(err));
  ops.write=observe_pipe; ops.poll=mb_system.poll;
  int rc=mb_publish(m,out[1],err[1],&r);
  MUST(rc==code && !fake.live && !close(out[1]) && !close(err[1]));
  MUST(read(code?out[0]:err[0],line,sizeof line)==0);
  MUST(read(code?err[0]:out[0],line,sizeof line)==(ssize_t)strlen(expected));
  MUST(!memcmp(line,expected,strlen(expected)));
  MUST(!read(code?err[0]:out[0],line,sizeof line));
  MUST(!close(out[0]) && !close(err[0]));
}
static void signed_record(void) {
  for(unsigned bit=0;bit<=1;bit++) {
    MbRow rows[2];
    unsigned char pub[240],keys[128],record[MB_RECORD],actual[MB_RECORD+1];
    char paths[3][1024];
    uint32_t done[4]={bit,1,1,bit?FILLED:BELOW};
    size_t n;
    int fd;
    Member *m=owner(2,1);
    subcase=bit;
    sign_rows(m,bit,keys);
    memcpy(rows,m->rows,sizeof rows);
    context(pub,&m->args);
    drop(m);
    m=links(2);
    MUST(mb_public(m,pub,sizeof pub));
    ops.read=mb_system.read; ops.close=output_close;
    MUST(mb_open_vm(m,MB_ON));
    ops.read=consume;
    collect_rows(m,rows);
    MUST(mb_settle(m,bit));
    MUST(mb_record(m,record,sizeof record,&n));
    m->export_fd=destination(paths[0]);
    memset(m->shares,0xad,sizeof m->shares); memset(m->seed,0xd3,sizeof m->seed);
    feed_done(m,done);
    MUST(mb_terminal(m) && mb_confirm(m,done));
    capture_result(m,0,bit?"member ok me=0 n=2 profile=4/3 bit=1 signed=1 settle=filled\n":
                          "member ok me=0 n=2 profile=4/3 bit=0 signed=1 settle=belowFloor\n");
    fd=open(paths[0],O_RDONLY);
    MUST(fd>=3 && read(fd,actual,sizeof actual)==(ssize_t)n && !close(fd));
    MUST(n==880 && !memcmp(actual,record,n));
    public_file(paths[1],pub,sizeof pub); public_file(paths[2],keys,sizeof keys);
    for(unsigned fail=0;fail<3;fail++) {
      m=owner(2,1);
      m->args.verify=1; m->args.n=m->args.pf=0; m->args.module[MB_FILL]=NULL;
      m->args.record=paths[0]; m->args.public_path=paths[1];
      m->args.members=fail==2?paths[1]:paths[2];
      MUST(mb_verify(m)==(fail!=2) && !fake.calls);
      if(fail==1) m->rows[1].att[0]^=1;
      if(fail==1) capture_result(m,3,"verify-t4 error reason=host_halt detail=abi tag=-\n");
      else if(fail==2) capture_result(m,2,"verify-t4 error reason=bad_config detail=public tag=-\n");
      else capture_result(m,0,bit?"verify-t4 ok n=2 profile=4/3 bit=1 settle=filled\n":
                                  "verify-t4 ok n=2 profile=4/3 bit=0 settle=belowFloor\n");
    }
    MUST(!unlink(paths[0]) && !unlink(paths[1]) && !unlink(paths[2]));
  }
}
static void output_cases(void) {
  for(unsigned i=0;i<10;i++) {
    int fd;
    char path[1024];
    Member *m=links(2);
    unsigned char keys[256],expected[MB_RECORD];
    size_t n;
    MbResult r;
    uint32_t done[4]={1,1,1,FILLED};
    subcase=i;
    public_rows(m,keys);
    memset(m->seed,0xd3,sizeof m->seed);
    m->res.stats=1; m->res.calls=7;
    MUST(mb_record(m,expected,sizeof expected,&n));
    if(i!=8) {
      feed_done(m,done);
      MUST(mb_terminal(m) && mb_confirm(m,done));
      MUST(m->res.sent==300 && m->res.received==300);
      m->res.sent=m->res.received=0;
    }
    if(i==9) mb_fail(m,CHECK);
    fd=m->export_fd=destination(path);
    ops.write=report_write; ops.close=output_close; fake.close_error=i==4;
    inject=i;
    memset(streamout,0,sizeof streamout); written=used[0]=used[1]=0;
    {
      int rc=mb_publish(m,1,2,&r);
      MUST(!fake.live && fake.closes==2 && !unlink(path) && fcntl(fd,F_GETFD)==-1);
      if(i<=1) {
        MUST(!rc && written==n && !memcmp(expected,exported,n));
        MUST(!strcmp((char *)streamout[0],"member ok me=0 n=2 profile=4/3 bit=1 signed=1 settle=filled\n"));
        MUST(!strcmp((char *)streamout[1],"member stats calls=7 steps=0 sent=0 received=0\n"));
      } else {
        MUST(rc && !used[0]);
        MUST(!strstr((char *)streamout[1],"stats") && !memchr(streamout[1],0xd3,256));
        if(i>=8) MUST(!written);
        if(i>=2 && i<=6) MUST(rc==3 && r.why==OUTPUT);
        if(i==2 || i==3 || i==7) MUST(written<n);
      }
    }
  }
}
static void remaining_allocations(void) {
  unsigned char pub[240],keys[128],record[MB_RECORD];
  char paths[3][1024];
  uint32_t pk[16]={0};
  MbRound r={15,PK,0,0,1,16};
  size_t n;
  Member *m=links(4);
  subcase=1;
  fake.fail=fake.alloc+1;
  MUST(!mb_broadcast(m,&r,pk) && m->res.why==MEMORY && !m->cast);
  MUST(!mb_broadcast(m,&r,pk) && fake.alloc==fake.fail);
  for(unsigned q=1;q<4;q++) MUST(!streams[q].tx);
  drop(m);
  MUST(fake.wiped==7 && fake.closes==3);
  m=owner(2,1);
  context(pub,&m->args);
  public_rows(m,keys);
  MUST(mb_record(m,record,sizeof record,&n));
  drop(m);
  public_file(paths[0],record,n);
  public_file(paths[1],pub,sizeof pub);
  public_file(paths[2],keys,sizeof keys);
  /* Owner, context, roster, record, executable, ABI storage. The VM
     constructor's five separate allocations are covered by life/vm. */
  for(int i=1;i<=6;i++) {
    MbArgs a=args(2,1);
    subcase=(unsigned)i+1;
    a.verify=1; a.module[MB_FILL]=NULL;
    a.record=paths[0]; a.public_path=paths[1]; a.members=paths[2];
    reset(); fake.fail=i;
    m=unit_new(&a,&ops);
    if(i==1) MUST(!m);
    else {
      MUST(m && !mb_verify(m) && m->res.why==MEMORY && !m->checked);
      MUST(!mb_verify(m) && m->res.why==MEMORY && !fake.calls);
      memset(m->seed,0xe1,sizeof m->seed);
      capture_result(m,3,"verify-t4 error reason=host_halt detail=memory tag=-\n");
    }
    MUST(!fake.live && fake.alloc==i && fake.wiped==i-1);
    MUST(fake.closes==(i==6?4:i-1));
  }
  MUST(!unlink(paths[0]) && !unlink(paths[1]) && !unlink(paths[2]));
}
static int invalid_second(void *ctx,struct pollfd *p,nfds_t n,int ms) {
  (void)ctx;
  MUST(n==3 && ms>0 && ms<=50);
  p[2].revents=POLLNVAL;
  return 1;
}
static void bad_descriptor(void) {
  Member *m=links(3);
  MbTransfer t[4]={0};
  uint32_t in[2][16]={{0}};
  for(unsigned q=1;q<3;q++) {
    t[q].recv=frame(CAST,q,0,PK,16);
    t[q].in=in[q-1];
  }
  ops.poll=invalid_second;
  MUST(!mb_pump(m,t) && m->res.why==SYSTEM && zeros(in,sizeof in));
  MUST(m->res.peer==2 && m->res.stage==15 && m->res.slot==PK);
  MUST(!mb_pump(m,t) && m->res.why==SYSTEM && m->res.peer==2);
  drop(m);
  MUST(fake.closes==2);
}
static void reason_cases(void) {
  static const char *const reason[]={"","guest_reject","bad_config","host_halt",
    "lost_link","late_message","bad_message"};
  static const char *const tag[]={"badProof","badShare","expired","reused","badPair",
    "belowFloor","badCert","belowTMin","badPrice","noFunds"};
  static const char *const detail[]={"","","usage","map","file","public","private","circuit","listen",
    "entropy","memory","module","abi","trap","limit","system","output",
    "refused","connect","eof","reset","pipe","io","read","write","round",
    "length","count","magic","version","kind","session","sender","recipient","origin",
    "stage","order","slot","batch","chunk","truncated","trailing","context","echo",
    "value","check","int","term"};
  MbResult r={0};
  char buf[256],want[256];
  MUST(ELEMS(detail)==MB_NWHY);
  r.stage=6; r.peer=2; r.slot=8; r.tag=MB_NONE;
  for(unsigned i=1;i<MB_NWHY;i++) {
    int rc=i==1?1:i<=LISTEN?2:i<=OUTPUT?3:i<=IO_ERROR?4:i<=ROUND?5:i<=CHECK?6:i==INTERRUPT?130:143;
    const char *name=rc>6?"interrupted":reason[rc];
    r.why=(MbWhy)i; subcase=i;
    MUST(mb_code(r.why)==rc);
    for(unsigned j=0;j<(i==1?10u:1u);j++) {
      const char *d=i==1?tag[j]:detail[i];
      r.tag=i==1?j:MB_NONE;
      snprintf(want,sizeof want,"member error reason=%s detail=%s stage=6 peer=2 slot=8 tag=%c\n",
               name,d,i==1?'0'+(int)j:'-');
      r.verify=0;
      MUST(mb_line(&r,buf,sizeof buf)==(int)strlen(want) && !strcmp(want,buf));
      r.verify=1;
      snprintf(want,sizeof want,"verify-t4 error reason=%s detail=%s tag=%c\n",
               name,d,i==1?'0'+(int)j:'-');
      MUST(mb_line(&r,buf,sizeof buf)>0 && !strcmp(buf,want));
    }
  }
  r.why=OK; r.n=4; r.pf=2; r.outcome=BELOW;
  MUST(!mb_code(OK) && mb_line(&r,buf,sizeof buf)>0 &&
       !strcmp(buf,"verify-t4 ok n=4 profile=64/32 bit=0 settle=belowFloor\n"));
  r.verify=0; r.me=3;
  MUST(mb_line(&r,buf,sizeof buf)>0 &&
       !strcmp(buf,"member ok me=3 n=4 profile=64/32 bit=0 signed=1 settle=belowFloor\n"));
  MUST(mb_line(&r,buf,3)<0 && mb_stats(&r,buf,5)<0);
}
static void tie_cases(void) {
  Member *m=links(3);
  MbTransfer t[4]={0};
  int ms=0;
  fake.now=m->deadline; fake.signal=SIGINT;
  MUST(!mb_time(m,LATE_READ,&ms) && m->res.why==INTERRUPT);
  MUST(!mb_fail(m,ABI) && m->res.why==INTERRUPT);
  clear_reason(m);
  for(unsigned q=1;q<3;q++) {
    t[q].send=frame(CAST,0,q,PK,16); t[q].out=words;
    t[q].recv=frame(CAST,q,0,PK,16); t[q].in=readback;
  }
  fake.signal=0;
  MUST(!mb_pump(m,t) && m->res.why==LATE_WRITE && m->res.peer==1 && m->res.slot==PK);
  clear_reason(m);
  m->res.calls=UINT64_MAX;
  MUST(!mb_add(m,&m->res.calls,1) && m->res.why==ABI);
  drop(m);
  MUST(mb_expired(0,1,0,0)==REFUSED && mb_expired(0,0,1,1)==CONNECT &&
       mb_expired(1,1,1,1)==LATE_WRITE && mb_expired(1,1,0,1)==LATE_READ &&
       mb_expired(1,0,0,0)==ROUND);
  MUST(mb_link_error(0,ECONNREFUSED)==REFUSED && mb_link_error(0,EIO)==CONNECT &&
       mb_link_error(1,EPIPE)==BROKEN && mb_link_error(1,ECONNRESET)==RESET &&
       mb_link_error(1,EIO)==IO_ERROR);
}
