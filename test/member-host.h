static unsigned script;
static WasmErr guest(void *ctx,WasmInstance *vm,uint32_t func,uint64_t limit,uint64_t *ret,
                     WasmStats *stats,WasmPoll poll,void *arg,int *stop) {
  uint64_t w[3]={2,1,0},v=2,raw[10];
  (void)ctx; (void)func;
  MUST(limit==WASM_STEP_LIMIT_DEFAULT);
  MUST(!wasm_mem_read_u64s(vm,192,raw,10) && raw[0]==0x03020100 && raw[7]==0x1f1e1d1c &&
       raw[8]==1 && raw[9]==42);
  *ret=0; stats->steps=17;
  if(script==1) *ret=1;
  if(script==2) *ret=3;
  if(script==3) return WASM_TRAP_DIV_ZERO;
  if(script==4) return WASM_TRAP_STEP_LIMIT;
  if(script==5) w[0]++;
  if(script==6) w[1]|=1ULL<<32;
  if(script==7) v=UINT64_MAX;
  if(script==8) w[0]=v=65537;
  if(script==9) w[0]=v=1;
  if(script==10) { fake.signal=SIGINT; *stop=poll(arg); return WASM_TRAP_STEP_LIMIT; }
  if(script==11) { fake.now=UINT64_MAX; *stop=poll(arg); return WASM_TRAP_DIV_ZERO; }
  if(script>=12) { *ret=2; v=script-12; }
  MUST(!wasm_mem_write_u64s(vm,0,&v,1) && !wasm_mem_write_u64s(vm,524552,w,3));
  return WASM_OK;
}
static void guest_cases(void) {
  const MbWhy want[]={OK,ABI,ABI,TRAP,LIMIT,ABI,ABI,ABI,ABI,ABI,INTERRUPT,ROUND};
  Member *m=owner(3,1);
  ops.invoke=guest;
  MUST(mb_open_vm(m,MB_FILL) && mb_seed(m));
  MUST(!mb_call(m,MB_FILL,"notAnExport",0,2) && m->res.why==MODULE); clear_reason(m);
  MUST(!mb_call(m,MB_FILL,"wkFillCert",65537,2) && m->res.why==ABI); clear_reason(m);
  for(script=0;script<=22;script++) {
    subcase=script;
    fake.now=123; fake.signal=0; clear_reason(m);
    m->buf->in[0]=42;
    MUST(mb_call(m,MB_FILL,"wkFillCert",1,2)==(script==0));
    MUST(m->res.why==(script<12?want[script]:script==22?ABI:REJECT));
    if(script>=12 && script<22) MUST(m->res.tag==script-12);
    MUST(zeros(m->buf->wide,sizeof m->buf->wide));
  }
  drop(m);
}
static void settle_cases(void) {
  Member *m=owner(3,1);
  for(unsigned b=0;b<2;b++) for(unsigned st=0;st<4;st++)
    for(unsigned v=0;v<=10;v++) {
      int good=(b && !st && v<2) || (!b && st==2 && v==5);
      clear_reason(m);
      MUST(mb_verdict(m,st,v,b)==good);
      if(good) MUST(m->res.outcome==(!b?BELOW:v?FILLED:UNFILLED));
      else MUST(m->res.why==(st==2 && v<10?REJECT:ABI));
    }
  drop(m);
}
static unsigned wide_fault;
static WasmErr wide_probe(void *ctx,WasmInstance *vm,uint32_t func,uint64_t limit,
                          uint64_t *ret,WasmStats *stats,WasmPoll poll,void *arg,int *stop) {
  static uint64_t payload[65537];
  uint64_t v=65536,head[9];
  (void)ctx; (void)func; (void)limit; (void)stats; (void)poll; (void)arg; (void)stop;
  MUST(wasm_mem_read_u64s(vm,192,head,9)==WASM_OK && head[8]==65536);
  for(unsigned i=0;i<8;i++) MUST(head[i]==0x03020100u+i*0x04040404u);
  MUST(wasm_mem_read_u64s(vm,264,payload,65537)==WASM_OK && !payload[65536]);
  for(unsigned i=0;i<65536;i++) MUST(payload[i]==0x80000000u+i);
  for(unsigned i=1;i<=65536;i++) payload[i]=0xffffffffu-i;
  payload[0]=v;
  if(wide_fault==1) payload[65536]|=1ULL<<32;
  if(wide_fault==2) payload[0]|=1ULL<<32;
  MUST(wasm_mem_write_u64s(vm,0,&v,1)==WASM_OK);
  MUST(wasm_mem_write_u64s(vm,524552,payload,65537)==WASM_OK);
  *ret=0;
  return WASM_OK;
}
static void wide_cases(void) {
  Member *m=owner(4,2);
  ops.invoke=wide_probe;
  MUST(mb_open_vm(m,MB_ON) && mb_seed(m));
  for(wide_fault=0;wide_fault<3;wide_fault++) {
    subcase=wide_fault;
    for(unsigned i=0;i<65536;i++) m->buf->in[i]=0x80000000u+i;
    MUST(mb_call(m,MB_ON,"wkCdStep",65536,65536)==!wide_fault);
    MUST(zeros(m->buf->wide,sizeof m->buf->wide) && zeros(m->buf->in,sizeof m->buf->in));
    if(wide_fault) {
      MUST(m->res.why==ABI && zeros(m->buf->out,sizeof m->buf->out));
      clear_reason(m);
    } else for(unsigned i=0;i<65536;i++) MUST(m->buf->out[i]==0xfffffffeu-i);
  }
  MUST(!mb_call(m,MB_ON,"wkCdStep",0,65537) && m->res.why==ABI && m->res.calls==3);
  drop(m);
}
static unsigned probe_len,probe_at,probe_calls;
static WasmErr bad_bit(void *ctx,WasmInstance *vm,uint32_t func,uint64_t limit,
                        uint64_t *ret,WasmStats *stats,WasmPoll poll,void *arg,int *stop) {
  uint64_t w[1+3*17]={0};
  (void)ctx; (void)func; (void)limit; (void)stats; (void)poll; (void)arg; (void)stop;
  probe_calls++;
  w[0]=probe_len;
  if(probe_at<probe_len) w[1+probe_at]=2;
  MUST(wasm_mem_write_u64s(vm,0,w,1)==WASM_OK);
  MUST(wasm_mem_write_u64s(vm,524552,w,1+probe_len)==WASM_OK);
  *ret=0;
  return WASM_OK;
}
static void guest_refusals(void) {
  const char *wrong[]={"wkEchoT1","wkStepProbeT1","wkConsT1","wkHashT1","wkStreamT1",
                       "wkTransposeT1","wkGfMulT1","settleT4"};
  Member *m=owner(3,1);
  ops.invoke=bad_bit;
  MUST(mb_open_vm(m,MB_WRK) && mb_open_vm(m,MB_ON) && mb_seed(m));
  probe_calls=0; probe_len=1; probe_at=1;
  for(unsigned i=0;i<ELEMS(wrong);i++) {
    subcase=i;
    MUST(!mb_call(m,i==7?MB_ON:MB_WRK,wrong[i],0,1) && m->res.why==ABI && !probe_calls);
    clear_reason(m);
  }
  probe_at=0;
  MUST(!mb_call(m,MB_ON,"wkOnOut",2,1) && m->res.why==ABI && !m->buf->out[0]);
  clear_reason(m);
  for(unsigned n=2;n<=4;n++) {
    unsigned stride=1+4*n;
    m->args.n=n;
    probe_len=3*stride;
    for(unsigned i=0;i<4;i++) {
      probe_at=i==3?stride+1:i*stride;
      subcase=n*10+i;
      m->buf->in[0]=n; m->buf->in[1]=0; m->buf->in[2]=3;
      MUST(mb_call(m,MB_ON,"wkOnEval",3+3*(4+8*n),probe_len)==(i==3));
      if(i!=3) MUST(m->res.why==ABI && zeros(m->buf->out,sizeof m->buf->out));
      else MUST(m->buf->out[probe_at]==2);
      clear_reason(m);
    }
  }
  MUST(probe_calls==13);
  m->res.why=TERMINATE;
  subcase=40;
  {
    int packed=mb_sign_input(m,1),accepted=mb_verdict(m,0,1,1);
    MUST(!packed && !accepted && m->res.why==TERMINATE);
  }
  drop(m);
}
static void entropy_cases(void) {
  for(int bad=0;bad<3;bad++) {
    Member *m=owner(3,1);
    fake.mode=bad;
    MUST(mb_seed(m)==!bad && fake.calls==1);
    if(bad) MUST(m->res.why==ENTROPY && !m->seeded && zeros(m->seed,32));
    else {
      for(unsigned i=0;i<8;i++) MUST(m->seed[i]==0x03020100+0x04040404*i);
    }
    MUST(!mb_seed(m) && fake.calls==1);
    drop(m);
  }
}
static void vm_cases(void) {
  const char *failure=member_vm_case();
  if(failure) fprintf(stderr,"vm: %s\n",failure);
  MUST(!failure);
}
static void owner_cases(void) {
  unsigned char p[240],x[16]={0};
  char path[1024];
  MbArgs a=args(2,0);
  int count=0;
  context(p,&a); public_file(path,p,240); a.public_path=path;
  for(int i=0;!i || i<=count;i++) {
    int f[2];
    Member *m;
    subcase=(unsigned)i;
    reset(); fake.fail=i;
    MUST(!pipe(f) && write(f[1],x,16)==16 && !close(f[1]));
    a.priv=f[0];
    m=unit_new(&a,&ops);
    if(!m) {
      MUST(i==1 && fake.closes==1 && !fake.calls);
    } else {
      int ok=mb_prepare(m);
      MUST(ok==!i);
      if(!i) {
        MUST(fake.calls==1 && m->seeded && m->res.calls==1);
        count=fake.alloc;
        memset(m->buf,0xcd,sizeof *m->buf);
        memset(m->shares,0xbd,sizeof m->shares);
      } else MUST(m->res.why==MEMORY);
      drop(m);
    }
    MUST(fcntl(f[0],F_GETFD)<0 && errno==EBADF && !fake.live);
  }
  MUST(count>=6 && !unlink(path));
  for(int i=0;i<4;i++) {
    Member *m=owner(2,0);
    int f[2];
    MUST(!pipe(f) && !close(f[1]));
    m->args.priv=f[0]; m->args.public_path=path;
    if(!i) m->args.public_path="/dev/null";
    if(i==1) m->args.public_path="test/bristol/tiny.txt";
    if(i==2) fake.signal=SIGTERM;
    if(i==3) fake.clock_error=1;
    MUST(!mb_prepare(m) && !fake.calls);
    drop(m);
    MUST(fcntl(f[0],F_GETFD)<0 && errno==EBADF);
  }
}
static int destination(char path[1024]) {
  int fd=temporary(path);
  MUST(!close(fd));
  fd=open(path,O_WRONLY);
  MUST(fd>=3);
  return fd;
}
static void before_private(void) {
  unsigned char p[240],shares[16]={1},b[16]={0};
  char path[1024];
  Member *m=owner(2,0);
  int f[2],watch;
  ssize_t got;
  context(p,&m->args); public_file(path,p,sizeof p);
  MUST(!pipe(f) && write(f[1],shares,16)==16 && !close(f[1]));
  watch=dup(f[0]);
  MUST(watch>=3);
  m->args.public_path=path; m->args.priv=f[0]; m->args.limit=1;
  MUST(!mb_prepare(m) && m->res.why==LIMIT && fake.calls==1);
  MUST(!unlink(path));
  drop(m);
  MUST(!(fcntl(watch,F_GETFL)&O_NONBLOCK));
  got=read(watch,b,sizeof b);
  MUST(!close(watch) && fcntl(f[0],F_GETFD)<0);
  MUST(got==16 && !memcmp(shares,b,16));
}
static void descriptor_flags(void) {
  for(unsigned i=0;i<2;i++) {
    Member *m=owner(2,1);
    char path[1024];
    int f=destination(path),p=open(path,O_RDONLY),watch,fl,after;
    subcase=i;
    MUST(f>=3 && p>=3);
    watch=dup(i?f:p);
    MUST(watch>=3);
    fl=fcntl(watch,F_GETFL);
    MUST(fl>=0 && !(fl&O_NONBLOCK));
    m->args.priv=p;
    if(i) m->args.export_fd=f;
    MUST(!mb_admit(m) && m->res.why==PRIVATE);
    drop(m);
    after=fcntl(watch,F_GETFL);
    MUST(!close(watch) && !unlink(path));
    if(!i) MUST(!close(f));
    MUST(after==fl);
  }
}
static void attachment_cases(void) {
  for(unsigned i=0;i<7;i++) {
    Member *m=owner(3,1);
    int a[2],extra;
    subcase=i;
    MUST(!socketpair(AF_UNIX,SOCK_STREAM,0,a));
    if(i<2) fake.fail=fake.alloc+1+(int)i;
    MUST(mb_attach(m,1,a[0])==(i>=2));
    if(i<2) MUST(m->res.why==MEMORY);
    if(i>=2) {
      memset(m->link[1].rx,0xb1,MB_FRAME);
      memset(m->link[1].tx,0x91,MB_FRAME);
      extra=i==5?a[0]:a[1];
      if(i==6) mb_fail(m,INTERRUPT);
      MUST(!mb_attach(m,(unsigned[]){0,0,0,3,1,2,2}[i],extra));
      MUST(m->res.why==(i==6?INTERRUPT:MAP));
    }
    drop(m);
    MUST(fcntl(a[0],F_GETFD)==-1 && errno==EBADF);
    if(i<2 || i==5) MUST(!close(a[1]) && fake.closes==1);
    else MUST(fcntl(a[1],F_GETFD)==-1 && errno==EBADF && fake.closes==2);
  }
}
static void descriptor_cases(void) {
  for(unsigned i=0;i<13;i++) {
    char path[1024],other[1100];
    int f[2],fd=destination(path);
    Member *m=owner(2,1);
    subcase=i;
    MUST(!pipe(f));
    m->args.priv=f[0]; m->args.export_fd=fd;
    if(i==1) MUST(!fchmod(fd,0644));
    if(i==2) MUST(write(fd,"a",1)==1 && lseek(fd,0,SEEK_SET)==0);
    if(i==3) MUST(lseek(fd,1,SEEK_SET)==1);
    if(i==4) MUST(!fcntl(fd,F_SETFL,O_APPEND));
    if(i==5) { snprintf(other,sizeof other,"%s.link",path); MUST(!link(path,other)); }
    if(i==6) { MUST(!close(fd)); m->args.export_fd=open(path,O_RDWR); }
    if(i==7) { MUST(!close(fd)); m->args.export_fd=f[1]; }
    if(i==8) { MUST(!close(fd)); m->args.export_fd=f[0]; }
    if(i==9) { MUST(!close(f[0])); m->args.priv=open(path,O_RDONLY); }
    if(i==10) { MUST(!close(f[0])); m->args.priv=f[1]; }
    if(i==11) MUST(!close(f[0]));
    if(i==12) MUST(!close(fd));
    MUST(mb_admit(m)==(i==0));
    if(!i) MUST((fcntl(fd,F_GETFD)&FD_CLOEXEC)!=0);
    drop(m);
    if(i!=7 && i!=10) MUST(!close(f[1]));
    MUST(fcntl(fd,F_GETFD)==-1 && fcntl(f[0],F_GETFD)==-1);
    MUST(!unlink(path));
    if(i==5) MUST(!unlink(other));
  }
}
static void startup_cases(void) {
  for(int i=0;i<=6;i++) {
    MbArgs a=args(3,1);
    MbResult r;
    Member *m;
    char path[1024],buf[160];
    int f[2];
    subcase=(unsigned)i;
    MUST(!pipe(f) && !close(f[1]));
    a.priv=f[0]; a.export_fd=destination(path);
    memset(&r,0xea,sizeof r);
    m=unit_start(&a,&r,i);
    if(!i) {
      MUST(m && m->io==&mb_system);
      mb_drop(m,&r);
      MUST(r.why==OK);
    } else {
      MUST(!m && r.why==(i==6?MEMORY:SYSTEM) && mb_code(r.why)==3);
      MUST(mb_line(&r,buf,sizeof buf)>0 && !strcmp(buf,i==6?
        "member error reason=host_halt detail=memory stage=- peer=- slot=- tag=-\n":
        "member error reason=host_halt detail=system stage=- peer=- slot=- tag=-\n"));
    }
    MUST(fcntl(a.priv,F_GETFD)<0 && errno==EBADF);
    MUST(fcntl(a.export_fd,F_GETFD)<0 && errno==EBADF && !unlink(path));
  }
}
/* Check the command's publication path, including failures without an
   allocated owner. Restore both streams before asserting on the result. */
enum OutputCase { CLOSED_RECORD, ALIASED_RECORD, UNKNOWN_RECORD, DISTINCT_RECORD };
enum ArgCase { VALID_ARGS, BAD_N_FIRST, BAD_N_LAST, BAD_PEER_FIRST, SECOND_RECORD, FIRST_RECORD };
static void check_output(int fail,enum OutputCase mode,enum ArgCase order,const char *want) {
  int priv[2],out[2],err[2],save_out,save_err,fd,rc,restore_out,restore_err;
  char path[1024],f[16],r[16],buf[192];
  struct stat st;
  const char *argv[]={"member","--me","0","--n","2","--listen","127.0.0.1:3000",
    "--peer","1=127.0.0.1:4000","--wrk","w","--wrkon","o","--circ","c",
    "--profile","4/3","--session",TEST_SID,"--public","p","--private-fd",f,
    "--settle-s13b","fill","--t4-record-fd",r,"--stats",NULL,NULL};
  int argc=ELEMS(argv)-2;
  MbWhy why,parse=order==VALID_ARGS?OK:order==BAD_PEER_FIRST?MAP:USAGE;
  MbArgs a;
  MUST(!fflush(NULL) && !pipe(priv) && !close(priv[1]) && !pipe(out) && !pipe(err));
  save_out=dup(1); save_err=dup(2);
  MUST(save_out>=3 && save_err>=3);
  fd=destination(path);
  snprintf(f,sizeof f,"%d",priv[0]); snprintf(r,sizeof r,"%d",fd);
  switch(order) {
    case VALID_ARGS: break;
    case BAD_N_FIRST: argv[4]="1"; break;
    case BAD_PEER_FIRST: argv[8]="x"; break;
    case BAD_N_LAST:
      argv[3]="--t4-record-fd"; argv[4]=r;
      argv[argc-3]="--n"; argv[argc-2]="1";
      break;
    case SECOND_RECORD: case FIRST_RECORD:
      /* A repeated flag is invalid. Only its first value can be owned. */
      if(order==SECOND_RECORD) argv[argc-2]=f;
      argv[argc++]="--t4-record-fd";
      argv[argc++]=order==SECOND_RECORD?r:f;
      break;
  }
  MUST(mb_args(&a,argc,argv)==parse);
  if(order==BAD_N_FIRST || order==BAD_PEER_FIRST) MUST(a.priv==-1 && a.export_fd==-1);
  else MUST(a.priv==priv[0] && a.export_fd==(order==SECOND_RECORD?priv[0]:fd));
  if(mode==CLOSED_RECORD) MUST(!close(fd));
  MUST(dup2(out[1],1)==1 && !close(out[1]));
  MUST(dup2(mode==ALIASED_RECORD?fd:err[1],2)==2 && !close(err[1]));
  unit_stat_error(mode==UNKNOWN_RECORD?fd:-1);
  rc=unit_command(argc,argv,fail,&why);
  unit_stat_error(-1);
  restore_err=dup2(save_err,2); restore_out=dup2(save_out,1);
  MUST(restore_out==1 && restore_err==2 && !close(save_out) && !close(save_err));
  if(a.priv<0) MUST(fcntl(priv[0],F_GETFD)>=0 && !close(priv[0]));
  else MUST(fcntl(priv[0],F_GETFD)<0 && errno==EBADF);
  if(a.export_fd!=fd && mode!=CLOSED_RECORD) MUST(fcntl(fd,F_GETFD)>=0 && !close(fd));
  else MUST(fcntl(fd,F_GETFD)<0 && errno==EBADF);
  MUST(!stat(path,&st) && !unlink(path));
  MUST(rc==(fail?3:2));
  if(parse!=OK) MUST(why==(fail==6?MEMORY:fail?SYSTEM:parse));
  MUST(st.st_size==0);
  MUST(read(out[0],buf,sizeof buf)==0 && !close(out[0]));
  MUST(read(err[0],buf,sizeof buf)==(ssize_t)strlen(want) && !memcmp(buf,want,strlen(want)));
  MUST(read(err[0],buf,sizeof buf)==0 && !close(err[0]));
}
static void command_output(int fail,enum OutputCase mode,const char *want) {
  check_output(fail,mode,VALID_ARGS,want);
}
static void closed_export(void) {
  command_output(0,CLOSED_RECORD,
    "member error reason=bad_config detail=usage stage=- peer=- slot=- tag=-\n");
  command_output(0,UNKNOWN_RECORD,"");
  command_output(0,ALIASED_RECORD,"");
}
static void startup_output(void) {
  for(int i=1;i<=6;i++) {
    const char *want=i==6?
      "member error reason=host_halt detail=memory stage=- peer=- slot=- tag=-\n":
      "member error reason=host_halt detail=system stage=- peer=- slot=- tag=-\n";
    subcase=(unsigned)i;
    command_output(i,DISTINCT_RECORD,want);
    command_output(i,ALIASED_RECORD,"");
    command_output(i,UNKNOWN_RECORD,"");
    command_output(i,CLOSED_RECORD,want);
  }
}
static void rejected_record(int fail,const char *want) {
  subcase=1; check_output(fail,ALIASED_RECORD,BAD_N_FIRST,"");
  subcase=2; check_output(fail,UNKNOWN_RECORD,BAD_N_FIRST,"");
  subcase=3; check_output(fail,DISTINCT_RECORD,BAD_N_FIRST,want);
  subcase=4; check_output(fail,CLOSED_RECORD,BAD_N_FIRST,want);
  subcase=5; check_output(fail,ALIASED_RECORD,BAD_N_LAST,"");
  subcase=6; check_output(fail,ALIASED_RECORD,SECOND_RECORD,"");
  subcase=7; check_output(fail,UNKNOWN_RECORD,SECOND_RECORD,"");
  subcase=8; check_output(fail,ALIASED_RECORD,FIRST_RECORD,"");
  subcase=9; check_output(fail,DISTINCT_RECORD,SECOND_RECORD,want);
}
static void reject_output(void) {
  rejected_record(0,"member error reason=bad_config detail=usage stage=- peer=- slot=- tag=-\n");
  subcase=10; check_output(0,ALIASED_RECORD,BAD_PEER_FIRST,"");
  subcase=11; check_output(0,DISTINCT_RECORD,BAD_PEER_FIRST,
    "member error reason=bad_config detail=map stage=- peer=- slot=- tag=-\n");
}
static void reject_startup(void) {
  rejected_record(1,"member error reason=host_halt detail=system stage=- peer=- slot=- tag=-\n");
  rejected_record(6,"member error reason=host_halt detail=memory stage=- peer=- slot=- tag=-\n");
}
/* Restore the real stream before any diagnostic or assertion. */
static void stream_stat(void) {
  for(int stream=0;stream<=2;stream++) {
    Member *m=owner(2,1);
    int f[2],fd,dupfd,fl,admitted;
    char path[1024];
    struct stat st;
    subcase=(unsigned)stream;
    fd=destination(path);
    MUST(!pipe(f) && !close(f[1]));
    dupfd=dup(f[0]);
    MUST(dupfd>=3);
    fl=fcntl(dupfd,F_GETFL);
    m->args.priv=f[0]; m->args.export_fd=fd;
    unit_stat_error(stream);
    admitted=mb_admit(m);
    unit_stat_error(-1);
    MbWhy why=m->res.why;
    drop(m);
    MUST(fake.closes==2 && !stat(path,&st) && !st.st_size && !unlink(path));
    MUST(fl>=0 && fl==fcntl(dupfd,F_GETFL) && !close(dupfd));
    MUST(!admitted && why==USAGE);
  }
}
static void alias_cases(void) {
  for(int stream=1;stream<=2;stream++) {
    Member *m=owner(2,1);
    char path[1024];
    int f[2],fd=destination(path),saved=dup(stream),accepted,restored,rc,diag[2];
    char line[128]={0};
    struct stat st;
    MbResult r;
    subcase=(unsigned)stream;
    MUST(!fflush(NULL) && saved>=3 && !pipe(f) && !close(f[1]) && !pipe(diag));
    m->args.priv=f[0]; m->args.export_fd=fd;
    MUST(dup2(fd,stream)==stream);
    accepted=mb_admit(m);
    rc=mb_publish(m,1,stream==1?diag[1]:2,&r);
    restored=dup2(saved,stream);
    MUST(restored==stream && !close(saved));
    MUST(!close(diag[1]));
    MUST(read(diag[0],line,sizeof line-1)>=0 && !close(diag[0]));
    MUST(!strcmp(line,stream==1?
      "member error reason=bad_config detail=usage stage=- peer=- slot=- tag=-\n":""));
    MUST(!accepted && rc==2 && r.why==USAGE && !stat(path,&st) && !st.st_size);
    MUST(!unlink(path) && fake.closes==2 && !fake.live);
  }
}
static int interrupt_wait(void *v,struct pollfd *p,nfds_t n,int ms) {
  Fake *f=v;
  MUST(n==1 && p->fd==103 && p->events==POLLIN && ms==50);
  f->signal=f->mode?SIGTERM:SIGINT;
  errno=EINTR;
  return f->mode?-1:1;
}
static void accept_stops(void) {
  for(unsigned i=0;i<4;i++) {
    Member *m=owner(2,1);
    struct pollfd listener={103,POLLIN,0};
    subcase=i;
    ops.poll=interrupt_wait; fake.mode=(int)i;
    if(i>=2) fake.now=m->deadline;
    MUST(mb_wait(m,&listener,1,i==3?REFUSED:CONNECT)<0);
    MUST(m->res.why==((MbWhy[]){INTERRUPT,TERMINATE,CONNECT,REFUSED})[i]);
    drop(m);
  }
}
static void clock_cases(void) {
  int ms;
  Member *m=owner(2,1);
  MUST(mb_time(m,ROUND,&ms) && ms==50);
  fake.now=m->deadline-1; MUST(mb_time(m,ROUND,&ms) && ms==1);
  fake.now++; MUST(!mb_time(m,ROUND,&ms) && m->res.why==ROUND); clear_reason(m);
  fake.now=UINT64_MAX-1; MUST(!mb_deadline(m) && m->res.why==SYSTEM); clear_reason(m);
  fake.clock_error=1; MUST(!mb_time(m,ROUND,&ms) && m->res.why==SYSTEM);
  drop(m);
  for(int k=0;k<4;k++) {
    MbTransfer t[4]={0};
    m=links(2); chunk=1; fake.advance=1000000;
    if(k==0) { t[1].send=frame(CAST,0,1,PK,16); t[1].out=words; }
    else { t[1].recv=frame(CAST,1,0,PK,16); t[1].in=readback; enqueue(m,t[1].recv,words); }
    if(k==2) paused=SIGTERM;
    if(k==3) fault=EIO;
    MUST(!mb_pump(m,t) && m->res.why==(k==0?LATE_WRITE:k==1?LATE_READ:k==2?TERMINATE:IO_ERROR));
    drop(m);
  }
}
static void signal_cases(void) {
  for(int i=0;i<2;i++) {
    int status;
    fflush(stdout);
    pid_t child=fork();
    MUST(child>=0);
    if(!child) {
      int f[2];
      int sig=i?SIGTERM:SIGINT;
      if(!mb_protect() || pipe(f) || close(f[0]) || write(f[1],"x",1)!=-1 ||
         errno!=EPIPE || close(f[1]) || raise(sig) || mb_system.stopped(NULL)!=sig ||
         raise(i?SIGINT:SIGTERM) || mb_system.stopped(NULL)!=sig) _exit(1);
      _exit(0);
    }
    MUST(waitpid(child,&status,0)==child && WIFEXITED(status) && !WEXITSTATUS(status));
  }
  {
    Member *m=links(2);
    uint32_t x[16]={0};
    MbRound r={15,PK,0,0,1,16};
    feed_broadcast(m,PK,16,0);
    fake.advance=1000000; m->deadline=fake.now+1000000000;
    paused=SIGINT;
    MUST(!mb_broadcast(m,&r,x) && m->res.why==INTERRUPT);
    drop(m);
  }
}
static unsigned half_case,half_calls;
static int half_shutdown(void *ctx,int fd) {
  Fake *f=ctx;
  MUST(fd==101);
  if(half_calls++) return 0;
  if(half_case==3) f->signal=SIGTERM;
  if(half_case==4) f->now=UINT64_MAX;
  errno=half_case==0?ECONNRESET:half_case==1?EPIPE:EINTR;
  return -1;
}
static void half_close(void) {
  const MbWhy expected[]={RESET,BROKEN,OK,TERMINATE,LATE_READ};
  for(half_case=0;half_case<ELEMS(expected);half_case++) {
    Member *m=links(2);
    subcase=half_case; half_calls=0;
    ops.shutdown=half_shutdown;
    m->res.stage=17; m->res.slot=DONE;
    MUST(mb_terminal(m)==(half_case==2));
    MUST(m->res.why==expected[half_case] && m->drained==(half_case==2));
    MUST(m->res.peer==(half_case==2?MB_NONE:1) && m->res.stage==17 &&
         m->res.slot==DONE && m->res.tag==MB_NONE);
    if(half_case!=2) MUST(!mb_terminal(m) && m->res.why==expected[half_case]);
    MUST(half_calls==(half_case==2?2u:1u));
    drop(m); MUST(fake.closes==1);
  }
}
static void terminal_cases(void) {
  for(unsigned j=0;j<5;j++) {
    Member *m=links(4);
    if(j==1) streams[3].n=1;
    if(j==2) mutate=1;
    if(j==3) fake.now=m->deadline;
    if(j==4) fault=ECONNRESET;
    MUST(mb_terminal(m)==(j==0));
    MUST(m->res.why==((MbWhy[]){OK,TRAILING,SYSTEM,LATE_READ,RESET})[j]);
    drop(m); MUST(fake.closes==3);
  }
}
