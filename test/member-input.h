/* Included only by membertool.c. */
#define TEST_SID "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
static void command_cases(void) {
  const char *v[48]={"member","--me","1","--n","3","--listen","127.0.0.1:3000",
    "--peer","0=127.0.0.1:2000","--wrk","w","--wrkon","o","--circ","c",
    "--profile","4/3","--session",TEST_SID,"--public","p","--private-fd","3",
    "--peer","2=127.0.0.1:4000","--limit","50000000000","--timeout","3600000",
    "--settle-s13b","f","--t4-record-fd","4","--stats"};
  static const struct {unsigned i;const char *s;} bad[]={
    {2,"-1"},{2,"3"},{2,"01"},{2,""},{2,"+1"},{2," 1"},{2,"1 "},{2,"4294967296"},
    {4,"1"},{4,"5"},{4,"1234567890123456789012"},{6,"127.0.0.1:65534"},
    {6,"127.0.0.1:65536"},{6,"127.0.0.1:0"},{6,"127.0.0.1:00200"},
    {6,"0.0.0.0:3000"},{6,"localhost:3000"},{6,"::1:3000"},{6,"127.0.0.2:3000"},
    {6,"127.0.0.1:2002"},{8,"2=127.0.0.1:2000"},{8,"1=127.0.0.1:2000"},
    {8,"4=127.0.0.1:2000"},{8,"0=127.0.0.1:4002"},{8,"0=127.0.0.1:65535"},
    {8,"0:127.0.0.1:3000"},{10,"-"},{12,""},{14,"--bad"},{16,"4/03"},{16,"1/1"},
    {18,"AB"},{18,"0000000000000000000000000000000000000000000000000000000000000000"},
    {18,"A00102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"},
    {18,TEST_SID "0"},{20,"-"},{22,"2"},{22,"2147483648"},{26,"50000000001"},
    {26,"0"},{26,"18446744073709551616"},{28,"3600001"},{28,"0"},{30,"-"},
    {32,"2"},{32,"3"},{32,"-1"},{32,"4x"},{33,"--seed"},{33,"--fault"},
    {33,"--n=3"},{33,"--stats=1"},{33,"extra"},{33,""}
  };
  MbArgs a;
  MUST(mb_args(&a,34,v)==OK && a.me==1 && a.stats && a.export_fd==4 && a.pf==1);
  MUST(mb_port(&a,0)==3000 && mb_port(&a,2)==4001 && mb_port(&a,1)==0);
  MUST(mb_args(&a,25,v)==OK && a.limit==50000000000ULL && a.timeout==300000 &&
       a.export_fd==-1 && !a.stats && a.sid[31]==31);
  for(unsigned i=0;i<ELEMS(bad);i++) {
    const char *orig=v[bad[i].i]; subcase=i;
    v[bad[i].i]=bad[i].s;
    MUST(mb_args(&a,34,v)!=OK);
    v[bad[i].i]=orig;
  }
  for(unsigned i=1;i<34;i+=2) {
    subcase=i; v[34]=v[i]; v[35]=v[i+1];
    MUST(mb_args(&a,i==33?35:36,v)!=OK);
    if(i!=33) MUST(mb_args(&a,(int)i+1,v)!=OK);
    if(i<25) {
      const char *tmp[40];
      memcpy(tmp,v,i*sizeof *v);
      memcpy(tmp+i,v+i+2,(32-i)*sizeof *v);
      MUST(mb_args(&a,32,tmp)!=OK);
    }
  }
  v[29]="--t4-record-fd"; v[30]="6";
  MUST(mb_args(&a,31,v)==USAGE);
  v[16]="1/1"; v[22]="2147483647"; v[6]="127.0.0.1:65533";
  v[26]="1"; v[28]="1";
  MUST(mb_args(&a,29,v)==OK && a.pf==0 && a.timeout==1 && a.limit==1);
  v[4]="2"; v[6]="127.0.0.1:65534"; v[16]="64/32";
  MUST(mb_args(&a,23,v)==OK && a.pf==2);
  v[4]="4"; v[6]="127.0.0.1:1"; v[25]="--peer"; v[26]="3=127.0.0.1:65532";
  MUST(mb_args(&a,27,v)==OK && mb_port(&a,3)==65533);
}
static void reader_args(void) {
  const char *v[16]={"verify-t4","--record","r","--members","k","--wrkon","m",
                    "--public","p","--limit","1","--timeout","7"};
  MbArgs a;
  MUST(mb_args(&a,13,v)==OK && a.verify && a.timeout==7);
  for(unsigned i=1;i<13;i+=2) {
    v[13]=v[i]; v[14]=v[i+1]; subcase=i;
    MUST(mb_args(&a,15,v)==USAGE);
    MUST(mb_args(&a,(int)i+1,v)==USAGE);
    v[i+1]="-";
    MUST(mb_args(&a,13,v)==USAGE);
    v[i+1]="1";
  }
  v[13]="--stats";
  MUST(mb_args(&a,14,v)==USAGE);
  v[13]="--private-fd"; v[14]="3";
  MUST(mb_args(&a,15,v)==USAGE);
  MUST(mb_args(&a,7,v)==USAGE);
}
static void public_cases(void) {
  unsigned char p[241];
  for(unsigned pf=0;pf<3;pf++) {
    Member *m=owner(3,pf);
    context(p,&m->args);
    MUST(mb_public(m,p,240) && m->pub[4]==0x03020100 && m->pub[11]==0x1f1e1d1c);
    for(unsigned i=0;i<=240;i++) {
      if(i==240) continue;
      subcase=i;
      MUST(!mb_public(m,p,i)); clear_reason(m);
      if(pf || i<80 || i>=236) {
        p[i]^=1;
        MUST(!mb_public(m,p,240)); clear_reason(m); p[i]^=1;
      }
    }
    MUST(!mb_public(m,p,241)); clear_reason(m);
    m->args.module[MB_FILL]=NULL;
    context(p,&m->args);
    for(unsigned i=20;i<=24;i++) {
      unsigned bits=i<23?mb_profiles[pf].h:(i==23?(pf==2?32:mb_profiles[pf].a):(pf==2?32:0));
      put32(p+4*i,bits==32?UINT32_MAX:(1u<<bits)-1);
      MUST(mb_public(m,p,240));
      if(bits!=32) {
        put32(p+4*i,1u<<bits);
        MUST(!mb_public(m,p,240)); clear_reason(m);
        put32(p+4*i,0);
      }
    }
    memset(p+228,255,8);
    MUST(mb_public(m,p,240)==(pf==2)); clear_reason(m);
    p[236]=1;
    MUST(!mb_public(m,p,240));
    drop(m);
  }
}
static void private_cases(void) {
  static const struct { unsigned pf,len; uint64_t x,y; int pass; } cases_in[]={
    {0,16,1,0,1},{0,16,0,2,0},{1,16,15,15,1},{1,16,16,0,0},
    {1,16,0,16,0},{1,0,0,0,0},{1,15,1,0,0},{1,17,1,0,0},
    {2,16,0x1020304050607080ULL,UINT64_MAX,1}
  };
  for(unsigned i=0;i<ELEMS(cases_in);i++) {
    int f[2]; unsigned char b[17]={0};
    Member *m=owner(2,cases_in[i].pf);
    subcase=i;
    MUST(pipe(f)==0);
    m->args.priv=f[0];
    for(unsigned j=0;j<8;j++) {
      b[j]=(unsigned char)(cases_in[i].x>>(8*j));
      b[j+8]=(unsigned char)(cases_in[i].y>>(8*j));
    }
    MUST(write(f[1],b,cases_in[i].len)==(ssize_t)cases_in[i].len && !close(f[1]));
    MUST(mb_admit(m) && (fcntl(f[0],F_GETFD)&FD_CLOEXEC) && (fcntl(f[0],F_GETFL)&O_NONBLOCK));
    MUST(mb_private(m)==cases_in[i].pass);
    MUST(fcntl(f[0],F_GETFD)==-1 && errno==EBADF);
    if(cases_in[i].pass) MUST(m->shares[0]==cases_in[i].x && m->shares[1]==cases_in[i].y);
    else MUST(m->res.why==PRIVATE && !fake.calls);
    drop(m);
    MUST(fake.closes==1);
  }
  {
    int f[2]; Member *m=owner(2,1);
    MUST(!pipe(f)); m->args.priv=f[0]; m->args.timeout=1;
    MUST(mb_admit(m) && mb_deadline(m));
    fake.advance=600000;
    MUST(!mb_private(m) && m->res.why==PRIVATE && !close(f[1]));
    drop(m);
  }
}
static unsigned char *circuit_file(Member *m,size_t *n) {
  unsigned char *b=NULL;
  MUST(mb_file(m,m->args.circ,MB_CIRCUIT,&b,n) && *n<MB_CIRCUIT);
  return b;
}
static void circuit_cases(void) {
  static const unsigned shape[3][9]={
    {1,1,6,29,35,15,9,3,12},{4,3,21,425,446,159,6,10,31},
    {64,32,288,73535,73823,24676,4,128,356}
  };
  for(unsigned pf=0;pf<3;pf++) {
    size_t len;
    Member *m=owner(3,pf);
    unsigned char *text=circuit_file(m,&len);
    const MbProfile *p=mb_profiles+pf;
    unsigned ands=0;
    const unsigned *d=shape[pf];
    FILE *fixture=fopen(m->args.circ,"r");
    char line[128];
    MUST(fixture && p->a==d[0] && p->h==d[1] && p->u==d[2] && p->g==d[3] &&
         p->w==d[4] && p->m==d[5] && p->b==d[6] && p->linear==d[7] && p->levels==d[8]);
    for(unsigned i=0;i<4;i++) MUST(fgets(line,sizeof line,fixture));
    MUST(mb_circuit(m,text,len));
    MbCircuit *c=m->circuit;
    MUST(c->ls[p->linear+1]==p->g-p->m && c->es[p->levels+1]==p->g);
    for(unsigned i=0;i<p->g;i++) {
      const MbGate *g=c->gate+i;
      subcase=i;
      unsigned x=0,y=0,out=0;
      char name[4];
      MUST(fgets(line,sizeof line,fixture));
      if(line[0]=='1') {
        MUST(sscanf(line,"1 1 %u %u %3s",&x,&out,name)==3 && !strcmp(name,"INV") && g->op==1);
      } else {
        MUST(sscanf(line,"2 1 %u %u %u %3s",&x,&y,&out,name)==4);
        MUST((!strcmp(name,"XOR") && !g->op) || (!strcmp(name,"AND") && g->op==2));
      }
      MUST(x==g->a && y==g->b && out==d[2]+i);
      for(unsigned linear=0;linear<2;linear++) {
        unsigned lev=linear?g->lin:g->level;
        const MbGate *left=x<d[2]?NULL:c->gate+(x-d[2]),*right=y<d[2]?NULL:c->gate+(y-d[2]);
        unsigned l=left?(linear?left->lin:left->level):0,r=right?(linear?right->lin:right->level):0;
        MUST(lev==(linear && g->op==2?0:1+(l>r?l:r)));
      }
      if(g->op==2) {
        MUST(g->base==p->u+ands && !g->lin && c->and_gate[ands]==i);
        ands++;
      } else MUST(g->base==MB_NONE && g->lin>0);
      MUST(g->a<p->u+i && g->b<p->u+i && (g->op!=1 || !g->b));
      if(g->a>=p->u) MUST(g->level>c->gate[g->a-p->u].level &&
                         (!g->lin || g->lin>c->gate[g->a-p->u].lin));
      if(g->b>=p->u) MUST(g->level>c->gate[g->b-p->u].level &&
                         (!g->lin || g->lin>c->gate[g->b-p->u].lin));
    }
    MUST(ands==p->m && fgetc(fixture)==EOF && !ferror(fixture) && !fclose(fixture));
    for(unsigned k=0;k<2;k++) {
      const uint32_t *s=k?c->ls:c->es,*order=k?c->linear:c->order;
      MUST(!s[1]);
      for(unsigned h=1;h<=(k?p->linear:p->levels);h++)
        for(unsigned j=s[h];j<s[h+1];j++) {
          const MbGate *g=c->gate+order[j];
          MUST((j==s[h] || order[j]>order[j-1]) && (k?g->lin:g->level)==h);
        }
    }
    mb_release(m,text,len);
    drop(m);
  }
  for(unsigned i=0;i<12;i++) {
    size_t n;
    Member *m=owner(2,1);
    unsigned char *b=circuit_file(m,&n);
    char tmp[9000],*s;
    memcpy(tmp,b,n); tmp[n]=0;
    s=strstr(tmp,"\n\n")+2; subcase=i;
    if(i==0) { tmp[10]='3'; tmp[14]='4'; }
    if(i==1) tmp[0]='9';
    if(i==2) tmp[3]='\t';
    if(i==3) tmp[n-2]='x';
    if(i==4) s[0]='3';
    if(i==5) s[2]='2';
    if(i==6) memcpy(tmp,"4294967296",10);
    if(i==7) s[strcspn(s,"\n")-2]=' ';
    if(i==8) memcpy(s,"1 1 1 2 21 INV\n",15);
    if(i==9) tmp[n]='\n';
    if(i==10) memcpy(s,"2 1 21 0 21 XOR\n",16);
    MUST(!mb_circuit(m,(unsigned char *)tmp,i==9?n+1:i==11?n-1:n) && m->res.why==CIRCUIT);
    mb_release(m,b,n);
    drop(m);
  }
}
static void failed_circuit(void) {
  static const unsigned char header[]="425 446\n6 4 4 3 3 3 4\n1 1\n\n";
  Member *m=owner(2,1);
  int before=fake.alloc;
  mb_fail(m,INTERRUPT);
  MUST(!mb_circuit(m,header,sizeof header-1) && m->res.why==INTERRUPT);
  MUST(!m->circuit && fake.alloc==before);
  drop(m);
}
static void digest_cases(void) {
  for(unsigned i=0;i<5;i++) {
    Member *m=owner(2,i<3?i:0);
    size_t n;
    unsigned char pub[240],*b=circuit_file(m,&n);
    context(pub,&m->args); subcase=i;
    MUST(mb_public(m,pub,240));
    if(i>=3) {
      char t[489],*p;
      memcpy(t,b,n); t[n]=0;
      p=strstr(t,"2 1 2 5 6 AND");
      MUST(p);
      if(i==3) p[4]='3';
      else { p[4]='5'; p[6]='2'; }
      memcpy(b,t,n);
    }
    MUST(mb_circuit(m,b,n));
    mb_release(m,b,n);
    MUST(mb_open_vm(m,MB_ON) && mb_seed(m));
    MUST(mb_digest(m)==(i<3));
    MUST(m->res.calls==(i==2?9:1) && fake.calls==1);
    if(i>=3) MUST(m->res.why==CIRCUIT);
    drop(m);
  }
}
