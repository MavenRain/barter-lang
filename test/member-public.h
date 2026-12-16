/* Recheck the G05 observations independently. The caller supplies the
   directory only after checking the exit and both streams of this G05.
   Neither the session file nor the roster is reconstructed from BTR1. */
static void observation(const char *dir,const char *name,char path[1024],
                        unsigned char *data,size_t size) {
  struct stat st,before;
  int n=snprintf(path,1024,"%s/%s",dir,name);
  MUST(n>0 && n<1024);
  MUST(!lstat(path,&before) && S_ISREG(before.st_mode));
  int fd=open(path,O_RDONLY|O_NONBLOCK);
  MUST(fd>=3 && !fstat(fd,&st) && S_ISREG(st.st_mode) && st.st_uid==geteuid());
  MUST(before.st_dev==st.st_dev && before.st_ino==st.st_ino);
  MUST(st.st_nlink==1 && !(st.st_mode&077) && st.st_size==(off_t)size);
  unsigned char end;
  MUST(read(fd,data,size)==(ssize_t)size && read(fd,&end,1)==0 && !close(fd));
}
static void public_verified(void) {
  const char *dir=getenv("MEMBER_G05");
  char paths[3][1024];
  struct stat st;
  unsigned char pub[240],expected[240],keys[192],b[1136];
  MUST(dir && *dir && !lstat(dir,&st) && S_ISDIR(st.st_mode));
  MUST(st.st_uid==geteuid() && !(st.st_mode&077));
  observation(dir,"context",paths[0],pub,sizeof pub);
  observation(dir,"members",paths[1],keys,sizeof keys);
  MbArgs a=args(3,1);
  memcpy(a.sid,pub+16,32);
  context(expected,&a);
  MUST(!memcmp(expected,pub,sizeof pub));
  observation(dir,"record",paths[2],b,sizeof b);
  MUST(!memcmp(b,"BTR1",4) && mb_get(b+4)==1 && mb_get(b+8)==284 && mb_get(b+12)==1);
  MUST(mb_get(b+16)==1 && !mb_get(b+20) && mb_get(b+24)==1 && !mb_get(b+28));
  MUST(!memcmp(pub,b+32,240));
  for(unsigned i=0;i<3;i++) MUST(!memcmp(keys+64*i,b+368+256*i,64));
  Member *m=owner(3,1);
  m->args.verify=1; m->args.n=m->args.pf=0; m->args.module[MB_FILL]=NULL;
  m->args.public_path=paths[0]; m->args.members=paths[1]; m->args.record=paths[2];
  MUST(mb_verify(m) && !fake.calls && m->res.calls==1 && m->checked);
  MUST(m->res.bit==1 && m->res.outcome==FILLED && m->args.n==3 && m->args.pf==1);
  for(unsigned i=0;i<3;i++) {
    const unsigned char *p=b+368+256*i;
    for(unsigned j=0;j<16;j++) MUST(m->rows[i].key[j]==mb_get(keys+64*i+4*j));
    for(unsigned j=0;j<24;j++) {
      MUST(m->rows[i].fill[j]==mb_get(p+64+4*j));
      MUST(m->rows[i].att[j]==mb_get(p+160+4*j));
    }
  }
  capture_result(m,0,"verify-t4 ok n=3 profile=4/3 bit=1 settle=filled\n");
  span_cases();
  record_cases();
  signed_record();
}

static void public_rejected(void) {
  unsigned char keys[128],record[MB_RECORD],other[128];
  size_t n=0;
  /* All lengths, every byte of the header, BPC1 and the three IDs,
     count overflow, wrong key order and duplication at each size. */
  test="layout";
  record_cases();
  /* Both message substitutions, changed ATT, a consistent but forged
     verdict tuple, short and changed executable images. */
  test="signatures";
  reader_cases();
  test="roster";
  Member *m=owner(2,1);
  sign_rows(m,1,keys);
  MUST(mb_settle(m,1) && mb_record(m,record,sizeof record,&n) && n==880);
  drop(m);
  m=owner(2,1);
  set_context(m);
  memcpy(other,keys+64,64); memcpy(other+64,keys,64);
  MUST(!mb_decode(m,record,n,other,sizeof other) && m->res.why==PUBLIC);
  clear_reason(m);
  /* A valid record for other signers cannot authenticate itself. */
  memcpy(other,keys,sizeof keys); other[1]^=1;
  MUST(!mb_decode(m,record,n,other,sizeof other) && m->res.why==PUBLIC);
  clear_reason(m);
  MUST(mb_decode(m,record,n,keys,sizeof keys) && mb_open_vm(m,MB_ON));
  test="threshold";
  memset(record+432,0,96); memset(record+688,0,96);
  MUST(mb_decode(m,record,n,keys,sizeof keys));
  MUST(!mb_settle(m,1) && m->res.why==REJECT && m->res.tag==6 && !m->checked);
  drop(m);

  /* Change only the low bit of an i64.const immediate in the last
     function. Prove the alternate executable still validates. */
  test="executable";
  const unsigned char *ref=mb_reference(MB_ON,&n);
  WasmModule *mod=NULL;
  unsigned char *changed=malloc(n);
  MUST(ref && n>16 && changed && ref[n-16]==0x42 && ref[n-15]==0xff);
  memcpy(changed,ref,n); changed[n-15]^=1;
  MUST(wasm_module_load(changed,n,&mod,NULL,0)==WASM_OK);
  MUST(wasm_module_validate_all(mod,NULL,NULL,0)==WASM_OK);
  wasm_module_free(mod);
  m=owner(2,1);
  MUST(!mb_load(m,MB_ON,changed,n) && m->res.why==MODULE && !m->vm[MB_ON].module);
  drop(m); free(changed);
}

#include <time.h>

/* Run the unmodified v1 reader with bounded, independently drained
   stdout and stderr. All children stay in the meter's process group. */
static int replay_check_bytes(const char *path,int json,int code,const char *want,size_t size) {
  const char *t1=getenv("MEMBER_T1");
  int f[2][2],status=0,ended=0,ok=1;
  struct timespec start,now;
  struct pollfd p[2];
  struct rlimit lim;
  size_t got=0;
  if(!t1) t1="build/t1.wasm";
  MUST(!getrlimit(RLIMIT_NOFILE,&lim) && lim.rlim_cur<=INT_MAX);
  MUST(!clock_gettime(CLOCK_MONOTONIC,&start) && !pipe(f[0]) && !pipe(f[1]));
  pid_t pid=fork();
  MUST(pid>=0);
  if(!pid) {
    if(dup2(f[0][1],1)!=1 || dup2(f[1][1],2)!=2) _exit(126);
    close(0);
    for(int fd=3;fd<(int)lim.rlim_cur;fd++) close(fd);
    if(json) execl("build/barterd","build/barterd","replay","--json",t1,path,(char *)NULL);
    else execl("build/barterd","build/barterd","replay",t1,path,(char *)NULL);
    _exit(127);
  }
  for(unsigned i=0;i<2;i++) {
    if(close(f[i][1])) ok=0;
    p[i]=(struct pollfd){f[i][0],POLLIN,0};
  }
  while(ok && (!ended || p[0].fd>=0 || p[1].fd>=0)) {
    if(clock_gettime(CLOCK_MONOTONIC,&now) || now.tv_sec-start.tv_sec>=20) {
      ok=0; break;
    }
    if(!ended) {
      pid_t w=waitpid(pid,&status,WNOHANG);
      if(w==pid) ended=1;
      else if(w<0 && errno!=EINTR) { ok=0; break; }
    }
    if(poll(p,2,20)<0) {
      if(errno==EINTR) continue;
      ok=0; break;
    }
    for(unsigned i=0;i<2;i++) if(p[i].revents) {
      char b[1024];
      ssize_t n=read(p[i].fd,b,sizeof b);
      if(n<0 && errno==EINTR) continue;
      if(!n) {
        if(close(p[i].fd)) ok=0;
        p[i].fd=-1;
      } else if(i || n<0 || (size_t)n>size-got || memcmp(b,want+got,(size_t)n)) ok=0;
      else got+=(size_t)n;
    }
  }
  if(!ended) {
    pid_t w;
    if(kill(pid,SIGKILL)<0 && errno!=ESRCH) ok=0;
    do w=waitpid(pid,&status,0); while(w<0 && errno==EINTR);
    if(w!=pid) ok=0;
  }
  for(unsigned i=0;i<2;i++) if(p[i].fd>=0 && close(p[i].fd)) ok=0;
  return ok && ended && WIFEXITED(status) && WEXITSTATUS(status)==code && got==size;
}

static void public_isolated(void) {
  const char *v1="test/barterd/replayRow.log";
  const char want[]="step 1 h 0 deposit accept next 0 paid 0\n"
                    "step 2 h 1 withdraw accept next 1 paid 0\n"
                    "step 3 h 3 amend accept next 1 paid 0\n"
                    "head 3 at 3 accts 2 spent 0\n";
  const char halt[]="halt log nul line 1\n";
  unsigned char keys[128],pub[240],b[MB_RECORD],after[MB_RECORD+1];
  char paths[3][1024],json[4096];
  size_t n=0;
  test="versions";
  reader_args(); record_cases();
  test="disclosure";
  descriptor_cases(); descriptor_flags();
  published_state(); output_cases();
  Member *m=owner(2,1);
  sign_rows(m,1,keys);
  context(pub,&m->args);
  MUST(mb_settle(m,1) && mb_record(m,b,sizeof b,&n) && n==880);
  drop(m);
  test="mixed";
  m=owner(2,1);
  set_context(m);
  MUST(mb_decode(m,b,n,keys,sizeof keys));
  for(unsigned i=0;i<4;i++) {
    const unsigned off[]={3,4,35,36};
    unsigned char old=b[off[i]];
    subcase=i;
    b[off[i]]=i%2?2:'2';
    MUST(!mb_decode(m,b,n,keys,sizeof keys) && m->res.why==PUBLIC);
    b[off[i]]=old;
    clear_reason(m);
  }
  drop(m);
  public_file(paths[0],b,n); public_file(paths[1],pub,sizeof pub);
  public_file(paths[2],keys,sizeof keys);
  /* Recheck a valid claim with no export handle. No replay record,
     ordinary fill entry, state change or second result is permitted. */
  test="verification-only";
  for(unsigned i=0;i<2;i++) {
    m=owner(2,1);
    m->args.verify=1; m->args.n=m->args.pf=0; m->args.module[MB_FILL]=NULL;
    m->args.record=i?v1:paths[0]; m->args.public_path=paths[1]; m->args.members=paths[2];
    if(!i) {
      MUST(mb_verify(m) && m->res.calls==1 && !fake.calls && m->export_fd<0);
      size_t count=1;
      MUST(!mb_record(m,after,sizeof after,&count) && !count && m->res.why==ABI);
    } else {
      MUST(!mb_verify(m) && m->res.why==FILE_ERROR && !m->res.calls && !m->checked);
    }
    drop(m);
  }
  test="v1-refusal";
  MUST(replay_check_bytes(paths[0],0,3,halt,sizeof halt-1));
  int fd=open(paths[0],O_RDONLY);
  MUST(fd>=3 && read(fd,after,sizeof after)==(ssize_t)n && !close(fd));
  MUST(!memcmp(after,b,n));
  for(unsigned i=0;i<3;i++) MUST(!unlink(paths[i]));
  test="legacy";
  FILE *f=fopen("test/barterd/json/replayRow.log.json","rb");
  MUST(f);
  n=fread(json,1,sizeof json,f);
  MUST(n && n<sizeof json && feof(f) && !ferror(f) && !fclose(f));
  MUST(replay_check_bytes(v1,0,0,want,sizeof want-1));
  MUST(replay_check_bytes(v1,1,0,json,n));
}
