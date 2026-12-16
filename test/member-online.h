/* Exercise the actual continuation with scripted guest and transport
   boundaries. No sockets or real guest instances in these trials. */
static int finish_load(Member *,unsigned,const unsigned char *,size_t);
static int finish_call(Member *,unsigned,const char *,size_t,size_t);
static int finish_open(Member *,const uint32_t *,unsigned,uint32_t *,unsigned,unsigned);
static int finish_cast(Member *,const MbRound *,const uint32_t *);
static int finish_pairs(Member *,MbTransfer [4]);
static int finish_settle(Member *,unsigned);
static int finish_drain(Member *);
#define mb_finish finish_run
#define mb_load finish_load
#define mb_call finish_call
#define mb_open_rows finish_open
#define mb_broadcast finish_cast
#define mb_pump finish_pairs
#define mb_settle finish_settle
#define mb_terminal finish_drain
#define routed finish_routed
#define Word FinishWord
#include "barterd/member_online.c"
#undef Word
#undef routed
#undef mb_terminal
#undef mb_settle
#undef mb_pump
#undef mb_broadcast
#undef mb_open_rows
#undef mb_call
#undef mb_load
#undef mb_finish

static struct {
  int live;
  unsigned stop,seen,keys,ands,masked,joined,gates,opens,pairs,signs,done,bit;
} ft;

static int finish_visit(Member *m) {
  unsigned s=m->res.stage;
  MUST(s>=10 && s<=17 && !m->res.why);
  ft.seen|=1u<<(s-10);
  if(ft.stop==s) fake.signal=SIGTERM;
  return mb_time(m,ROUND,NULL);
}
static int finish_load(Member *m,unsigned id,const unsigned char *src,size_t size) {
  size_t len;
  MUST(id==MB_WRK && src==mb_reference(MB_WRK,&len) && size==len);
  MUST(!m->vm[MB_WRK].module && !m->vm[MB_FILL].instance);
  return finish_visit(m);
}
static int finish_open(Member *m,const uint32_t *rows,unsigned count,
                       uint32_t *bits,unsigned batch,unsigned chunk) {
  const MbProfile *p=mb_profiles+m->args.pf;
  unsigned off=ft.opens/2*512;
  MUST(rows && count && count<=512 && m->res.slot==OB);
  if(m->res.stage==10) {
    MUST(off<p->m && batch==off && chunk==ft.opens%2);
    MUST(count==(p->m-off>512?512:p->m-off));
  } else {
    MUST(!batch && !chunk);
    if(m->res.stage==13) MUST(count==3*p->h+p->a);
    else MUST(m->res.stage==14 && count==1);
  }
  ft.opens++;
  memset(bits,0,((count+31)/32)*sizeof *bits);
  return finish_visit(m);
}
static int finish_pairs(Member *m,MbTransfer t[4]) {
  unsigned p=m->args.me;
  for(unsigned q=0;q<m->args.n;q++) {
    if(p==q) MUST(!t[q].in && !t[q].out);
    else if(p<q) {
      MUST(!t[q].in && t[q].out && t[q].send.slot==ZS &&
           t[q].send.to==q && t[q].send.from==p && t[q].send.words==8);
      MUST(t[q].out[0]==100*p+q);
    } else {
      MUST(!t[q].out && t[q].in && t[q].recv.slot==ZS &&
           t[q].recv.from==q && t[q].recv.to==p && t[q].recv.words==8);
      t[q].in[0]=100*q+p;
    }
  }
  ft.pairs++;
  return finish_visit(m);
}
static int finish_call(Member *m,unsigned id,const char *name,size_t in,size_t out) {
  unsigned n=m->args.n,p=m->args.me;
  const MbProfile *pf=mb_profiles+m->args.pf;
  Word *a=m->buf->in,*z=m->buf->out;
  unsigned cnt=a[2],slot=0;
  MUST(in<=MB_MAX && out<=MB_MAX && id==(!strcmp(name,"wkFillCert")?MB_FILL:MB_ON));
  if(!finish_visit(m)) return 0;
  memset(z,0,out*sizeof *z);
  if(!strcmp(name,"wkGbKeys")) {
    MUST(in==4 && a[0]==n && a[1]==p && a[2]==ft.keys &&
         a[3] && !(a[3]%4) && a[3]<=4096 && out==4*a[3]);
    ft.keys+=a[3];
  } else if(!strcmp(name,"wkGbRows")) {
    unsigned stride=13+3*(1+8*(n-1));
    MUST(cnt && cnt<=512 && in==3+stride*cnt && out==16*n*cnt);
    for(unsigned j=0;j<cnt;j++)
      MUST(a[3+stride*j]==m->circuit->and_gate[ft.ands+j]);
    /* Number every block and every word before chunking. */
    for(unsigned j=0;j<out;j++) z[j]=1+16*n*ft.ands+j;
    ft.ands+=cnt;
  } else if(!strcmp(name,"wkGbZs")) {
    z[0]=n-p-1;
    MUST(in==2 && out==1+11*z[0]);
    for(unsigned j=0;j<z[0];j++) {
      pool_seg(z,j,p+1+j,ZS,8);
      z[1+3*z[0]+8*j]=100*p+p+1+j;
    }
  } else if(!strcmp(name,"wkGbMask")) {
    unsigned before=4+8*(n-1),b=a[3],j=4;
    MUST(cnt==ft.masked && b && b<=(n==4?512u:1024u));
    MUST(in==before+16*b && out==4+16*b);
    for(unsigned q=0;q<n;q++) if(q!=p) {
      MUST(a[j]==(q<p?100*q+p:100*p+q)); j+=8;
    }
    for(j=0;j<16*b;j++) MUST(a[before+j]==1+16*cnt+j);
    memcpy(z+4,a+before,16*b*sizeof *z);
    slot=GS; ft.masked+=b;
  } else if(!strcmp(name,"wkGbJoin")) {
    MUST(in==2+a[1]*n && out==4+a[1] && a[0]==n);
    for(unsigned q=0;q<n;q++) for(unsigned i=0;i<a[1];i++)
      MUST(a[2+q*a[1]+i]==1+16*ft.joined+i);
    for(unsigned i=0;i<a[1];i++) z[4+i]=0x10000000+16*ft.joined+i;
    slot=GC; ft.joined+=a[1]/16;
  } else if(!strcmp(name,"wkOnIn")) {
    MUST(cnt==pf->u && in==3+5*cnt && out==4+4*cnt);
    slot=ON;
  } else if(!strcmp(name,"wkOnEval")) {
    unsigned pos=3;
    MUST(cnt && cnt<=512 && out==cnt*(1+4*n));
    for(unsigned i=0;i<cnt;i++) {
      unsigned g=a[pos+1];
      MUST(g==m->circuit->order[ft.gates++]);
      MUST(a[pos]==m->circuit->gate[g].op);
      pos+=4+8*n;
      if(m->circuit->gate[g].op==2) {
        unsigned base=m->circuit->gate[g].base-pf->u;
        MUST(pos+16*n+4<=in);
        for(unsigned j=0;j<16*n;j++) MUST(a[pos+j]==0x10000000+16*n*base+j);
        pos+=16*n+4;
      }
    }
    MUST(pos==in);
  } else if(!strcmp(name,"wkOnOut")) {
    MUST(in==2 && out==1);
    z[0]=ft.bit;
  } else if(!strcmp(name,"wkAttKey")) {
    MUST(!in && out==16 && m->seeded && !zeros(m->seed,sizeof m->seed));
    MUST(!m->pool && !m->pool_words && zeros(m->shares,sizeof m->shares));
    MUST(fake.live==ft.live-1 && zeros(m->buf,sizeof *m->buf));
  } else if(!strcmp(name,"wkAttSign")) {
    MUST(in==51 && out==28 && a[24]==ft.bit && a[49]==(ft.bit?m->pub[57]:0));
    slot=ATT; ft.signs++;
  } else if(!strcmp(name,"wkFillCert")) {
    MUST(!in && out==24 && ft.signs==1);
  } else MUST(!strcmp(name,"wkGbLin") || !strcmp(name,"wkGbMulDE") ||
              !strcmp(name,"wkGbMulZ"));
  if(slot) { z[0]=1; pool_seg(z,0,MB_CAST,slot,(unsigned)out-4); }
  return 1;
}
static int finish_cast(Member *m,const MbRound *r,const Word *src) {
  MUST(r->stage==m->res.stage && r->slot==m->res.slot && r->words<=MB_MAX);
  if(!finish_visit(m)) return 0;
  if(r->slot==GS || r->slot==GC)
    MUST(r->chunk+r->rows==(r->slot==GS?ft.masked:ft.joined));
  if(r->slot==PK || r->slot==ATT || r->slot==FILL) m->collected++;
  if(r->slot==DONE) {
    MUST(r->words==4 && src[0]==ft.bit && src[1]==1 && src[2]==m->pub[59]);
    memcpy(m->done,src,sizeof m->done);
    memcpy(m->verified_pub,m->pub,sizeof m->pub);
    memcpy(m->verified_rows,m->rows,sizeof m->rows);
    m->agreed=1; ft.done++;
  }
  for(unsigned i=0;i<m->args.n;i++) memcpy(m->cast->origin[i],src,4*r->words);
  return 1;
}
static int finish_settle(Member *m,unsigned value) {
  MUST(m->collected==3 && m->res.stage==16 && value==ft.bit);
  m->res.outcome=value?FILLED:BELOW;
  m->verified_bit=value; m->checked=1;
  return finish_visit(m);
}
static int finish_drain(Member *m) {
  MUST(m->agreed && ft.done==1 && m->res.stage==17);
  m->drained=1;
  return finish_visit(m);
}

static void continuation_trial(unsigned n,unsigned pf,unsigned me,unsigned fail,
                               unsigned stop,unsigned value) {
  size_t len;
  Member *m=owner(n,pf);
  const MbProfile *p=mb_profiles+pf;
  unsigned char *file=circuit_file(m,&len);
  int base;
  memset(&ft,0,sizeof ft);
  ft.bit=value; ft.stop=stop;
  m->args.me=m->res.me=me;
  MUST(mb_circuit(m,file,len));
  mb_release(m,file,len);
  m->buf=mb_alloc(m,sizeof *m->buf);
  m->cast=mb_alloc(m,sizeof *m->cast);
  m->pool_words=(p->u+4*p->m)*(1+8*(n-1));
  m->pool=mb_alloc(m,4*m->pool_words);
  MUST(m->buf && m->cast && m->pool && mb_seed(m));
  memset(m->buf,0xa7,sizeof *m->buf);
  memset(m->cast,0x62,sizeof *m->cast);
  m->pool[1]=0x12345678;
  m->pub[2]=n; m->pub[3]=pf; m->pub[57]=pf?3:1; m->pub[59]=pf!=0;
  m->shares[0]=1; m->shares[1]=1;
  m->revealed=7; m->opened=17*((1u<<n)-1);
  m->res.stage=9; m->res.slot=OPEN;
  ft.live=fake.live; base=fake.alloc;
  if(fail) fake.fail=base+(int)fail;
  MUST(finish_run(m)==(!fail && !stop));
  MUST(fake.alloc==base+(fail?(int)fail:4));
  MUST(m->res.why==(fail?MEMORY:stop?TERMINATE:OK));
  MUST(fake.live==ft.live-1 && !m->pool && !m->pool_words);
  MUST(zeros(m->shares,sizeof m->shares) && zeros(m->seed,sizeof m->seed));
  MUST(zeros(m->buf,sizeof *m->buf) && zeros(m->cast,sizeof *m->cast));
  if(fail || stop) {
    MUST(!mb_completed(m) && !ft.done && m->res.stage==(fail?10:stop));
    MUST(!finish_run(m) && m->res.why==(fail?MEMORY:TERMINATE));
  } else {
    MUST(ft.seen==(pf?255u:191u) && ft.done==1 && ft.pairs==1 && ft.signs==1);
    MUST(ft.keys==((p->u+p->m+3)/4)*4 && ft.gates==p->g && ft.ands==p->m);
    MUST(ft.masked==n*p->m && ft.joined==n*p->m && ft.opens==2*((p->m+511)/512)+2);
    MUST(mb_completed(m) && (!pf || mb_verified(m)));
    MUST(!finish_run(m) && m->res.why==ABI);
  }
  MUST(fake.calls==1 && fake.alloc==base+(fail?(int)fail:4));
  drop(m);
  MUST(fake.wiped==fake.alloc-(fail!=0));
  subcase++;
}
static void continuation_faults(void) {
  for(unsigned i=1;i<=4;i++) continuation_trial(2,0,0,i,0,1);
  for(unsigned s=10;s<=17;s++) continuation_trial(3,1,1,0,s,1);
}
static void continuation_routes(void) {
  for(unsigned n=2;n<=4;n++) for(unsigned p=0;p<n;p++)
    continuation_trial(n,n>2,p,0,0,p%2);
  /* Offline only. 1024 blocks is not an integral number of triples
     of blocks, so the next chunk continues the preceding AND. */
  continuation_trial(3,2,2,0,0,1);
}
