/* The public data below are test observations. No live run or worker keys. */
static void span_cases(void) {
  const uint32_t sizes[]={5,3,39,1,50,17,3,10,18,2618};
  const uint64_t offsets[]={2248,18656,18680,174336,182536,182936,183072,188360,188440,211328};
  char line[768],name[100];
  FILE *f=fopen("test/wrktool.c","r");
  MUST(f);
  for(unsigned i=0;i<10;i++) {
    const T4FixSpan *s=T4_FIX_SPANS+i;
    unsigned j=0;
    subcase=i;
    MUST(s->off==offsets[i] && s->count==sizes[i] && s->off+8*s->count<=234216);
    snprintf(name,sizeof name," T4_FIX_S%u[] = {",i<7?i+1:i+2);
    while(fgets(line,sizeof line,f) && !strstr(line,name)) {}
    MUST(!feof(f));
    while(fgets(line,sizeof line,f) && strncmp(line,"};",2)) {
      char *p=line;
      while((p=strstr(p,"0x"))!=NULL) {
        unsigned a;
        MUST(sscanf(p,"0x%8x",&a)==1 && j<s->count && s->words[j++]==a);
        p+=2;
      }
    }
    MUST(j==s->count);
  }
  while(fgets(line,sizeof line,f) && !strstr(line," T4_FIX_SPANS[10]")) {}
  for(unsigned i=0;i<10;i++) {
    unsigned k=0,s=0; unsigned long long off=0;
    MUST(fgets(line,sizeof line,f) && sscanf(line," {%lluULL, T4_FIX_S%u, %uu}",&off,&k,&s)==3);
    MUST(k==(i<7?i+1:i+2) && off==offsets[i] && s==sizes[i]);
  }
  MUST(!fclose(f));
  MUST(T4_FIX_S1[0]==2 && T4_FIX_S6[0]==3 && T4_FIX_S7[1]==1 && T4_FIX_S7[2]==2);
}
static void set_context(Member *m) {
  unsigned char p[240];
  context(p,&m->args);
  MUST(mb_public(m,p,240));
}
static void public_rows(Member *m,unsigned char *keys) {
  set_context(m);
  for(unsigned j=0;j<m->args.n;j++) for(unsigned k=0;k<64;k++) {
    uint32_t word=0x91002000+j*64+k;
    if(k<16) {
      m->rows[j].key[k]=word;
      put32(keys+64*j+4*k,word);
    } else if(k<40) m->rows[j].fill[k-16]=word;
    else m->rows[j].att[k-40]=word;
  }
  m->checked=1; m->res.bit=1; m->res.outcome=FILLED;
  m->collected=3; m->verified_bit=1;
  memcpy(m->verified_pub,m->pub,sizeof m->pub);
  memcpy(m->verified_rows,m->rows,sizeof m->rows);
}

/* Observe the actual scalar input before the guest reuses linear memory.
   Offsets include the 24 slots preceding the arguments. Each public
   constant is also compared to the driver by span_cases. */
static unsigned image_bit;
static WasmErr inspect_image(void *ctx,WasmInstance *vm,uint32_t func,uint64_t limit,
                             uint64_t *ret,WasmStats *stats,WasmPoll poll,void *arg,int *stop) {
  static uint64_t image[24+29896+1],seen[24+29896+1];
  const Member *m=arg;
  const unsigned start[]={281,2332,2335,21792,22817,22867,22884,23545,23555,26416};
  const unsigned count[]={5,3,39,1,50,17,3,10,18,2618};
  uint64_t result=image_bit?1:5;
  unsigned n=m->args.n;
  (void)ctx; (void)func; (void)limit; (void)stats; (void)poll; (void)stop;
  memset(image,0,sizeof image);
  image[24]=image[22904]=image[29279]=n;
  image[29277]=m->args.pf; image[29278]=image_bit;
  for(unsigned j=0;j<n;j++) {
    unsigned key=0x91002000+64*j;
    for(unsigned i=0;i<16;i++)
      image[25+j*16+i]=image[22905+j*40+i]=image[29280+j*40+i]=key+i;
    for(unsigned i=0;i<24;i++) {
      image[22921+j*40+i]=key+16+i;
      image[29296+j*40+i]=key+40+i;
    }
  }
  for(unsigned s=0;s<10;s++) for(unsigned i=0;i<count[s];i++)
    image[start[s]+i]=T4_FIX_SPANS[s].words[i];
  MUST(wasm_mem_read_u64s(vm,0,seen,ELEMS(seen))==WASM_OK);
  for(unsigned i=0;i<ELEMS(image);i++) { subcase=i; MUST(seen[i]==image[i]); }
  /* The next call must not inherit a dirty gap, last slot or guard. */
  memset(seen,0xa7,sizeof seen);
  MUST(wasm_mem_write_u64s(vm,0,seen,ELEMS(seen))==WASM_OK);
  MUST(wasm_mem_write_u64s(vm,0,&result,1)==WASM_OK);
  *ret=image_bit?0:2;
  return WASM_OK;
}
static void failed_verification(void) {
  Member *m=owner(2,1);
  unsigned char keys[128],out[MB_RECORD];
  size_t len=1;
  public_rows(m,keys);
  MUST(mb_verified(m));
  mb_fail(m,BAD_ECHO);
  MUST(!mb_verified(m));
  memset(out,0xa5,sizeof out);
  MUST(!mb_record(m,out,sizeof out,&len) && !len && m->res.why==BAD_ECHO);
  for(unsigned i=0;i<sizeof out;i++) MUST(out[i]==0xa5);
  drop(m);
}
static void image_cases(void) {
  unsigned char keys[256];
  for(unsigned n=2;n<=4;n++) for(unsigned pf=1;pf<=2;pf++) {
    Member *m=owner(n,pf);
    public_rows(m,keys);
    ops.invoke=inspect_image;
    MUST(mb_open_vm(m,MB_ON));
    memset(m->seed,0xa5,sizeof m->seed);
    for(image_bit=0;image_bit<2;image_bit++) {
      uint32_t expected[51]={0};
      for(unsigned j=0;j<8;j++) {
        expected[j]=T4_STMT[j]; expected[j+8]=mb_profiles[pf].digest[j];
        expected[j+25]=T4_RID[j];
      }
      expected[16]=2; expected[17]=1; expected[18]=2; expected[19]=4;
      expected[24]=image_bit; expected[49]=3*image_bit;
      for(unsigned j=0;j<16;j++) expected[33+j]=T4_FIX_S6[1+j];
      memset(m->buf->in,0xa7,52*4);
      MUST(mb_sign_input(m,image_bit) && !memcmp(m->buf->in,expected,sizeof expected));
      MUST(m->buf->in[51]==0xa7a7a7a7u);
      MUST(mb_settle(m,image_bit) && m->checked && m->res.bit==image_bit);
      for(unsigned k=0;k<4;k++) {
        unsigned char b[MB_RECORD];
        size_t len;
        uint32_t *word=k==0?m->rows[n-1].key:k==1?m->rows[0].fill:
                       k==2?m->rows[0].att:m->pub+4;
        subcase=400+10*image_bit+k;
        MUST(mb_record(m,b,sizeof b,&len));
        *word^=0x40;
        MUST(!mb_record(m,b,sizeof b,&len) && !len && m->res.why==ABI);
        *word^=0x40;
        clear_reason(m);
      }
    }
    MUST(m->res.calls==2 && !fake.calls);
    drop(m);
  }
}
static void record_cases(void) {
  unsigned char b[MB_RECORD+1],keys[257],out[MB_RECORD],pub[240];
  size_t len=0;
  for(unsigned n=2;n<=4;n++) {
    Member *m=owner(n,1);
    public_rows(m,keys);
    memset(m->seed,0xa5,sizeof m->seed); memset(m->shares,0xde,sizeof m->shares);
    MUST(!mb_record(m,b,367+256*n,&len)); clear_reason(m);
    MUST(mb_record(m,b,sizeof b,&len) && len==368+256*n);
    context(pub,&m->args);
    memset(out,0,sizeof out); memcpy(out,"BTR1",4); out[4]=1; put32(out+8,92+64*n);
    out[12]=out[16]=out[24]=1;
    memcpy(out+32,pub,240);
    {
      const char *ids="e761388924302568521522496444e3afa492eac4c6a3bc2ff9df66e8249642a3"
        "1261a69594e13eeea935f4d35b7d9150568384633f7544aebbe2bb4155aacc9c"
        "f4aa8e04beb94d6e13376d0bd6008e717a61c5a6393d7e54602caf366ffb2db9";
      for(unsigned i=0;i<96;i++) {
        unsigned v;
        MUST(sscanf(ids+i*2,"%2x",&v)==1);
        out[272+i]=(unsigned char)v;
      }
    }
    for(unsigned i=0;i<64*n;i++) put32(out+368+i*4,0x91002000+i);
    MUST(!memcmp(b,out,len));
    MUST(mb_decode(m,b,len,keys,n*64));
    for(unsigned i=0;i<=len;i++) {
      subcase=i;
      MUST(!mb_decode(m,b,i==len?len+1:i,keys,n*64));
      clear_reason(m);
    }
    for(unsigned i=0;i<368;i++) {
      subcase=i;
      b[i]^=1;
      MUST(!mb_decode(m,b,len,keys,n*64) && m->res.why==PUBLIC);
      b[i]^=1; clear_reason(m);
    }
    put32(b+8,UINT32_MAX);
    MUST(!mb_decode(m,b,len,keys,n*64)); clear_reason(m); put32(b+8,92+64*n);
    MUST(!mb_decode(m,b,len,keys,n*64-1)); clear_reason(m);
    MUST(!mb_decode(m,b,len,keys,n*64+1)); clear_reason(m);
    memcpy(b+368,keys+64,64); memcpy(b+624,keys,64);
    MUST(!mb_decode(m,b,len,keys,n*64)); clear_reason(m);
    memcpy(b+624,keys+64,64); memcpy(keys,keys+64,64);
    MUST(!mb_decode(m,b,len,keys,n*64)); clear_reason(m);
    memcpy(b,"barter-log 1",12); MUST(!mb_decode(m,b,len,keys,n*64)); clear_reason(m);
    m->args.module[MB_FILL]=NULL; m->pub[59]=0; m->checked=1;
    MUST(!mb_record(m,b,sizeof b,&len));
    drop(m);
  }
}
static int temporary(char path[1024]) {
  const char *dir=getenv("TMPDIR");
  int fd;
  int n=snprintf(path,1024,"%s/member.XXXXXXXX",dir?dir:"/tmp");
  MUST(n>0 && n<1024);
  fd=mkstemp(path);
  MUST(fd>=3 && !fchmod(fd,0600));
  return fd;
}
static void public_file(char path[1024],const void *b,size_t n) {
  int fd=temporary(path);
  MUST(write(fd,b,n)==(ssize_t)n && !close(fd));
}
/* The test caller supplies independent retained PK observations. Real guest
   calls only. Rebuild each row with a separate fixed test input. */
static void sign_rows(Member *m,unsigned bit,unsigned char *roster) {
  unsigned n=m->args.n;
  set_context(m);
  MUST(mb_open_vm(m,MB_ON) && mb_open_vm(m,MB_FILL));
  for(unsigned j=0;j<n;j++) {
    MbRow *r=m->rows+j;
    fake.base=(unsigned char)(32*j);
    m->seeded=0;
    MUST(mb_seed(m));
    MUST(mb_call(m,MB_ON,"wkAttKey",0,16));
    memcpy(r->key,m->buf->out,64);
    for(unsigned k=0;k<16;k++) put32(roster+64*j+4*k,m->buf->out[k]);
    MUST(mb_sign_input(m,bit));
    MUST(m->buf->in[24]==bit && m->buf->in[49]==(bit?3u:0u) && !m->buf->in[50]);
    MUST(mb_call(m,MB_ON,"wkAttSign",51,28));
    MUST(m->buf->out[0]==1 && m->buf->out[1]==MB_CAST &&
         m->buf->out[2]==ATT && m->buf->out[3]==24);
    memcpy(r->att,m->buf->out+4,96);
    MUST(mb_call(m,MB_FILL,"wkFillCert",0,24));
    memcpy(r->fill,m->buf->out,96);
  }
  MUST(mb_unique(m->rows,n));
}
static void reader_cases(void) {
  unsigned char keys[256],record[MB_RECORD],pub[240];
  char paths[3][1024];
  for(unsigned bit=0;bit<2;bit++) {
    size_t n;
    Member *m=owner(2,1);
    sign_rows(m,bit,keys);
    context(pub,&m->args);
    MUST(mb_settle(m,bit) && m->checked && m->res.outcome==(bit?FILLED:BELOW));
    MUST(mb_record(m,record,sizeof record,&n));
    MUST(record[16]==bit && record[20]==(bit?0:2) && record[24]==(bit?1:5));
    drop(m);
    public_file(paths[0],record,n); public_file(paths[1],pub,sizeof pub);
    public_file(paths[2],keys,128);
    m=owner(2,1);
    m->args.verify=1; m->args.n=0; m->args.pf=0; m->args.module[MB_FILL]=NULL;
    memset(m->args.sid,0,32);
    m->args.record=paths[0]; m->args.public_path=paths[1]; m->args.members=paths[2];
    MUST(mb_verify(m) && !fake.calls && m->res.bit==bit && m->res.calls==1 &&
         m->res.outcome==(bit?FILLED:BELOW));
    MUST(!unlink(paths[0]) && !unlink(paths[1]) && !unlink(paths[2]));
    if(bit) {
      for(unsigned i=0;i<4;i++) {
        unsigned char bad[MB_RECORD];
        memcpy(bad,record,n);
        subcase=i;
        if(!i) { bad[16]=0; bad[20]=2; bad[24]=5; }
        if(i==1) memcpy(bad+432,record+528,96);
        if(i==2) memcpy(bad+528,record+432,96);
        if(i==3) bad[528]^=1;
        MUST(mb_decode(m,bad,n,keys,128));
        MUST(!mb_settle(m,bad[16]) && m->res.why==REJECT && m->res.tag==6);
        clear_reason(m);
      }
    }
    drop(m);
  }
  for(unsigned id=0;id<3;id++) {
    size_t len;
    const unsigned char *p=mb_reference(id,&len);
    unsigned char *changed=malloc(len);
    Member *m=owner(2,1);
    MUST(changed && p);
    memcpy(changed,p,len);
    changed[len-5]^=1;
    MUST(!mb_load(m,id,changed,len) && m->res.why==MODULE && !m->vm[id].module);
    clear_reason(m);
    MUST(!mb_load(m,id,p,len-1));
    free(changed); drop(m);
  }
}
