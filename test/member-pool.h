/* Drive the actual preprocessor with scripted WkBuf answers. The live
   target links the original guest adapter. No selector in the host. */
static int pool_reply(Member *,unsigned,const char *,size_t,size_t);
#define mb_preprocess pool_run
#define mb_open_rows pool_open_rows
#define mb_call pool_reply
#include "barterd/member_prep.c"
#undef mb_call
#undef mb_preprocess
#undef mb_open_rows

enum { P_OK, P_LATE, P_BAD_C, P_CUT, P_LAST_F, P_OPEN, P_BAD_BIT, P_SHORT,
       P_ALLOC, P_STOP, P_DIRECT };
static struct {
  Member *m;
  int fault;
  unsigned step,variant,frames[4],cm,opens,checks,coins[4],obs,comb;
  void *scratch;
} pt;

static unsigned pq(int fd) {
  for(unsigned q=0;q<pt.m->args.n;q++) if(pt.m->link[q].fd==fd) return q;
  MUST(0);
  return 0;
}
static int pool_poll(void *ctx,struct pollfd *f,nfds_t n,int ms) {
  int k=0;
  (void)ctx;
  MUST(ms>0 && ms<=50 && n==pt.m->args.n);
  for(unsigned i=0;i<n;i++) if(f[i].fd>=0) {
    MUST(pq(f[i].fd)==i);
    f[i].revents=f[i].events;
    k++;
  }
  MUST(k);
  return k;
}
/* Tiny profile schedule, expanded independently of mb_plan. */
static void pool_frame(unsigned q,const unsigned char *b) {
  unsigned n=pt.m->args.n,p=pt.m->args.me,j=pt.frames[q]++;
  unsigned kind=POINT,origin=p,st=0,sl=0,bt=0,ch=0,nw=0;
  unsigned per=n+1;
  static const unsigned slots[3]={U,CH,CK},sizes[3]={16384,8,200},order[3]={0,2,1};
  MUST(mb_get(b+64)==j+2 && mb_get(b+48)==p && mb_get(b+52)==q);
  if(j<4) {
    st=1; sl=j%2?B2:B1; bt=j%2?p*n+q:q*n+p; ch=j/2;
    nw=j%2?35840:18944;
  } else if(j<7 || (j>=10 && j<13)) {
    st=j<7?2:4; bt=st==4; j=(j-4)%3;
    sl=slots[j]; nw=sizes[j];
  } else if(j<10) {
    st=3; sl=D; ch=512*(j-7); nw=j==9?7:16;
  } else {
    unsigned k=j-13;
    if(k<6*per) {
      unsigned z=k/per;
      st=z<2?5:6; bt=order[z/2]; sl=z%2?REVEAL:CM;
      nw=sl==CM?8:bt==0?16:bt==2?12:12+4*n;
      k%=per;
    } else {
      unsigned z;
      k-=6*per; z=k/(per+1); k%=per+1;
      MUST(z<35);
      st=z<3?7:z<27?8:9; bt=z<3?z:z<27?1+(z-3)/3:z-26;
      ch=st==8?(z-3)%3:0;
      nw=st==8?5:1;
      if(!k) { sl=OB; nw*=129; }
      else { sl=OPEN; k--; }
    }
    if(sl!=OB) { kind=k?ECHO:CAST; origin=k?k-1:p; }
  }
  MUST(mb_get(b)==80+4*nw && mb_get(b+12)==kind && mb_get(b+56)==origin);
  MUST(mb_get(b+60)==st && mb_get(b+68)==sl && mb_get(b+72)==bt);
  MUST(mb_get(b+76)==ch && mb_get(b+80)==nw);
  if(kind==POINT) MUST(mb_get(b+84)==100*sl+q);
}
static ssize_t pool_send(void *ctx,int fd,const void *buf,size_t count) {
  unsigned q=pq(fd);
  MbLink *l=pt.m->link+q;
  (void)ctx;
  MUST(buf==l->tx+l->tp && count && count<=16384);
  if(!l->tp) pool_frame(q,l->tx);
  return (ssize_t)count;
}
static ssize_t pool_recv(void *ctx,int fd,void *buf,size_t count) {
  unsigned q=pq(fd),p=pt.m->args.me,n=pt.m->args.n;
  MbLink *l=pt.m->link+q;
  unsigned sl=mb_get(l->tx+68);
  (void)ctx;
  MUST(buf==l->rx+l->rp && count && count<=16384 && l->rp+count<=l->tn);
  memcpy(buf,l->tx+l->rp,count);
  if(l->rp==4) {
    MUST(count==80);
    mb_put(l->rx+48,q); mb_put(l->rx+52,p);
    if(mb_get(l->tx+12)!=ECHO) mb_put(l->rx+56,q);
    if(sl==B1 || sl==B2) mb_put(l->rx+72,sl==B1?p*n+q:q*n+p);
  }
  if(l->rp==84 && mb_get(l->tx+12)==POINT) mb_put(buf,1000*sl+q);
  return (ssize_t)count;
}
static void pool_seg(Word *o,unsigned j,unsigned dest,unsigned slot,unsigned words) {
  o[1+3*j]=dest; o[2+3*j]=slot; o[3+3*j]=words;
}
static unsigned label_m(unsigned q) { return 0x13100000+256*pt.variant+q; }
static unsigned label_k(unsigned q) { return 0x24200000+256*pt.variant+q; }
static void pool_lane(Word *v,unsigned rows,unsigned q) {
  for(unsigned i=0;i<4*rows;i++) {
    v[i]=label_m(q); v[i+4*rows]=label_k(q);
  }
}
static int pool_reply(Member *m,unsigned id,const char *name,size_t len,size_t want) {
  Word *a=m->buf->in,*o=m->buf->out;
  unsigned n=m->args.n,p=m->args.me,st=m->res.stage,q=a[2],t=a[3],w=1+8*(n-1);
  static const unsigned order[3]={0,2,1};
  MUST(m==pt.m && !m->res.why && id==MB_WRK && len<=MB_MAX && want<=MB_MAX);
  if(pt.fault==P_STOP && st==pt.step) {
    fake.signal=SIGTERM;
    return mb_time(m,ROUND,NULL);
  }
  memset(o,0,4*want);
#define IS(s) (!strcmp(name,"wk" s))
  if(pt.fault==P_DIRECT) {
    const char *target[]={"wkBotSend","wkBotRecv2","wkCotS1","wkCotR2","wkCotS2","wkTriW"};
    if(!strcmp(name,target[pt.step])) { m->res.tag=1; return mb_fail(m,REJECT); }
  }
  if(IS("CotInit")) {
    MUST(len==2 && a[0]==n && a[1]==p && want==132);
    o[128]=0x7777;
    if(pt.fault==P_LATE && pt.step) fake.now=m->deadline;
  } else if(IS("BotRecv1") || IS("BotSend") || IS("BotRecv2")) {
    int send=IS("BotSend");
    MUST(a[9]==64 && !(a[8]%64) && a[8]<128*n*n);
    q=send?(a[8]/128)%n:a[8]/128/n;
    MUST(q!=p && a[8]/128==(send?p*n+q:q*n+p));
    if(send) {
      MUST(len==18954 && a[10]==1000*B1+q && want==35840);
      o[0]=100*B2+q;
    } else if(IS("BotRecv1")) {
      MUST(len==74 && want==18944);
      o[0]=100*B1+q;
    } else {
      MUST(len==35914 && a[74]==1000*B2+q && want==512);
      o[0]=300+2*q+(a[8]/64)%2;
    }
  } else if(IS("TnRand")) {
    MUST(len==3 && !a[1] && a[0]==(st==2?1u:2u) && a[2]==32*want);
    o[0]=st==2?0x155555:17; o[want-1]=UINT32_MAX;
  } else if(IS("CotR1") || IS("CotS1") || IS("CotR2") || IS("CotS2")) {
    Word *h=a+(IS("CotR1")?8:0);
    q=h[2];
    MUST(h[0]==n && h[1]==p && q<n && q!=p && h[3]==(st==4) && h[4]==4096 && h[5]==40);
    if(IS("CotR1")) {
      MUST(len==142 && want==32903 && !a[141] && !(a[140]>>24));
      if(st==4) MUST(zeros(a+14,512));
      o[0]=2; pool_seg(o,0,q,U,16384); pool_seg(o,1,MB_LOCAL,T,16512);
      o[7]=100*U+q;
      for(unsigned i=0;i<16384;i++) o[7+16384+i]=label_m(q);
      if(pt.fault==P_SHORT) o[3]--;
    } else if(IS("CotS1")) {
      MUST(len==17414 && a[6]==300+2*q && a[518]==301+2*q && a[1030]==1000*U+q);
      MUST(want==16399);
      o[0]=2; pool_seg(o,0,q,CH,8); pool_seg(o,1,MB_LOCAL,Q,16384);
      o[7]=100*CH+q;
      for(unsigned i=0;i<16384;i++) o[15+i]=label_k(q);
    } else if(IS("CotR2")) {
      MUST(len==16526 && a[6]==1000*CH+q && a[14]==label_m(q) && want==204);
      o[0]=1; pool_seg(o,0,q,CK,200); o[4]=100*CK+q;
    } else {
      MUST(len==16598 && a[6]==100*CH+q && a[14]==label_k(q) && a[16398]==1000*CK+q);
      MUST(want==1); o[0]=4056;
    }
  } else if(IS("TriD") || IS("TriW")) {
    unsigned k=a[4]/32;
    MUST(k==(t==1024?7u:16u) && a[5]==(IS("TriD")?label_k(q):label_m(q)));
    if(IS("TriD")) {
      MUST(want==7+2*k);
      o[0]=2; pool_seg(o,0,q,D,k); pool_seg(o,1,MB_LOCAL,UB,k);
      o[7]=100*D+q; o[7+k]=600+q;
    } else {
      MUST(want==4+k && a[len-k]==1000*D+q);
      o[0]=1; pool_seg(o,0,MB_LOCAL,WB,k); o[4]=700+q;
    }
  } else if(IS("TriZ")) {
    unsigned j=0;
    MUST(want==a[2]/32 && len==3+2*n*want);
    for(q=0;q<n;q++) if(q!=p) {
      MUST(a[3+(2+j)*want]==700+q && a[3+(1+n+j)*want]==600+q);
      j++;
    }
  } else if(IS("TnBitAcc")) {
    MUST(a[3]<=256 && len==13+3+w+a[3]*w && want==w+3);
    MUST(a[4]<=1 && (!a[4] || (!a[2] && a[3]==128)));
    for(unsigned i=0;i<a[3];i++) {
      unsigned j=0;
      for(q=0;q<n;q++) if(q!=p) {
        Word *v=a+16+w+w*i+1+8*j++;
        MUST(v[0]==label_m(q) && v[4]==label_k(q));
      }
    }
    for(unsigned i=0;i<w+3;i++) o[i]=20+i;
  } else if(IS("TnCommit") || IS("TnBitZ")) {
    unsigned ctr=a[10],k=ctr==0?8:ctr==2?4:4+4*n;
    MUST(pt.cm<3 && ctr==order[pt.cm++] && want==23+k);
    MUST(pt.opens==(pt.cm-1)*n);
    if(ctr==1) {
      MUST(IS("TnBitZ") && len==18+w);
      for(unsigned j=0;j<4;j++) MUST(a[11+j]==(n%2?20+j:0) && a[15+j]==20+j);
    } else MUST(IS("TnCommit") && a[11]==k && len==12+k && a[12]==(ctr?20u:17u));
    o[0]=2; pool_seg(o,0,MB_CAST,CM,8); pool_seg(o,1,MB_LOCAL,OP,k+8);
    o[7]=33+ctr; o[15]=44+ctr;
  } else if(IS("TnOpen")) {
    unsigned ctr=a[11];
    MUST(pt.opens<3*n && ctr==order[pt.opens/n] && a[10]==pt.opens%n);
    MUST(len==29+want && a[12]==want && a[13]==33+ctr && a[21]==44+ctr);
    pt.opens++;
    for(unsigned i=0;i<want;i++) o[i]=20+i;
    if(pt.fault==P_BAD_C && ctr==1 && a[10]==1) o[1]++;
  } else if(IS("TnBitChk")) {
    MUST(len==2+n*(4+4*n)+4*(n-1) && want==1 && pt.opens==3*n);
    for(unsigned j=0;j<n-1;j++) MUST(a[2+n*(4+4*n)+4*j]==28+8*j);
    o[0]=1;
  } else if(IS("TnCoins")) {
    MUST(len==11 && want==1024 && (a[0]==2 || a[0]==3));
    MUST(a[1]==1024*pt.coins[a[0]]++ && a[2]==1024);
    o[0]=UINT32_MAX;
  } else if(IS("TnOpenOut")) {
    unsigned j=0,k=a[2],z=k/32+4*k;
    MUST(k==(st==8?160u:32u) && t==MB_CAST && len==4+k/32+4*k*(n-1));
    MUST(want==1+(3+z)*(n-1));
    o[0]=n-1;
    for(q=0;q<n;q++) if(q!=p) {
      MUST(a[4+k/32+4*k*j]==label_m(q));
      pool_seg(o,j,q,OB,z); o[1+3*(n-1)+j*z]=100*OB+q; j++;
    }
    pt.obs++;
  } else if(IS("TnOpenChk")) {
    MUST(want==t/32 && a[4]==1000*OB+q && a[len-1]==label_k(q));
    pt.checks++;
    if(pt.fault==P_OPEN && st==7) { m->res.tag=1; return mb_fail(m,REJECT); }
    if(q==1 && ((pt.fault==P_CUT && pt.obs==3) ||
                (pt.fault==P_LAST_F && pt.obs==27))) o[0]=1;
  } else {
    unsigned k=(st==8?135:15),z=t/32,pos=4+(IS("BkF")?2:IS("BkComb")?1:0)*z;
    MUST(IS("BkDE") || IS("BkF") || IS("BkComb"));
    MUST(t==((k+31)&~31u) && want==z+8*t && len==pos+want*(IS("BkDE")?2:IS("BkF")?4:3));
    for(;pos<len;pos+=(unsigned)want) {
      MUST(a[pos+z]==label_m(q) && a[pos+z+4*t]==label_k(q));
      for(unsigned i=k;i<t;i++) {
        MUST(!memcmp(a+pos+z+4*i,a+pos+z+4*(k-1),16));
        MUST(!memcmp(a+pos+z+4*t+4*i,a+pos+z+4*t+4*(k-1),16));
      }
    }
    if(IS("BkComb")) pt.comb++;
    pool_lane(o+z,t,q);
    if(pt.fault==P_BAD_BIT && q==2) o[0]=1;
  }
#undef IS
  return 1;
}
static void pool_release(void *ctx,void *ptr,size_t size) {
  if(pt.fault==P_LATE && !pt.step && ptr==pt.scratch) fake.now=pt.m->deadline;
  release(ctx,ptr,size);
}
static void *pool_alloc(void *ctx,size_t size) {
  void *p=allocate(ctx,size);
  if(size==sizeof(Prep)) pt.scratch=p;
  return p;
}
static void pool_trial(unsigned n,unsigned p,int fault,unsigned step,MbWhy why,
                       unsigned stage,unsigned slot,unsigned peer) {
  int fd[4]={-1,-1,-1,-1};
  Member *m=owner(n,0);
  unsigned width=1+8*(n-1),base;
  memset(&pt,0,sizeof pt);
  pt.m=m; pt.fault=fault; pt.step=step; pt.variant=subcase+1;
  m->args.me=m->res.me=p;
  m->buf=mb_alloc(m,sizeof *m->buf);
  MUST(m->buf && mb_seed(m));
  m->ready=1;
  for(unsigned q=0;q<n;q++) if(q!=p) {
    fd[q]=open("/dev/null",O_RDWR);
    MUST(fd[q]>=3 && mb_attach(m,q,fd[q]));
    m->link[q].sent=m->link[q].received=2;
  }
  base=(unsigned)fake.alloc;
  ops.read=pool_recv; ops.write=pool_send; ops.poll=pool_poll;
  ops.alloc=pool_alloc; ops.release=pool_release;
  if(fault==P_ALLOC) fake.fail=(int)(base+step);
  MUST(pool_run(m)==(why==OK));
  MUST(m->res.why==why && !m->ready && m->res.tag==(why==REJECT?1u:MB_NONE));
  if(why==OK) {
    MUST(m->pool && m->pool_words==66*width && pt.cm==3 && pt.opens==3*n);
    MUST(pt.coins[2]==1 && pt.coins[3]==2 && pt.obs==35 && pt.checks==35*(n-1));
    MUST(pt.comb==8*(n-1) && m->revealed==7 && !m->committed);
    for(unsigned i=0;i<66;i++) {
      Word *row=m->pool+i*width;
      unsigned j=0;
      MUST(row[0]==(i<21 && !(i%2)));
      for(unsigned q=0;q<n;q++) if(q!=p) {
        MUST(pt.frames[q]==48+41*(n+1) && m->link[q].sent==2+pt.frames[q]);
        for(unsigned k=0;k<4;k++) {
          MUST(row[1+8*j+k]==label_m(q));
          MUST(row[5+8*j+k]==label_k(q));
        }
        j++;
      }
    }
    MUST(!mb_preprocess(m) && m->res.why==ABI);
  } else {
    MUST(!m->pool && !m->pool_words && m->res.stage==stage);
    MUST(m->res.slot==slot && m->res.peer==peer);
    MUST(!pool_run(m) && m->res.why==why);
  }
  if(fault!=P_ALLOC || step!=1) MUST(zeros(m->buf,sizeof *m->buf));
  MUST(!m->cast || zeros(m->cast,sizeof *m->cast));
  MUST(zeros(m->c,sizeof m->c) && zeros(m->coin_c,sizeof m->coin_c));
  MUST(fake.calls==1 && fake.alloc==(int)base+(fault==P_ALLOC?(int)step:stage<=5 && why!=OK?4:5));
  drop(m);
  for(unsigned q=0;q<n;q++) if(q!=p) MUST(fcntl(fd[q],F_GETFD)<0 && errno==EBADF);
  MUST(fake.wiped==fake.alloc-(fault==P_ALLOC) && fake.closes==(int)n-1);
  subcase++;
}
static void pool_routes(void) {
  for(unsigned n=2;n<=4;n++) for(unsigned p=0;p<n;p++)
    pool_trial(n,p,P_OK,0,OK,9,OPEN,MB_NONE);
}
static void pool_faults(void) {
  static const unsigned sl[10]={0,MB_NONE,U,D,U,CM,MB_NONE,OB,OB,OB};
  for(unsigned j=1;j<=5;j++)
    pool_trial(2,0,P_ALLOC,j,MEMORY,j==5?5:1,j==5?CM:MB_NONE,MB_NONE);
  for(unsigned j=1;j<=9;j++) pool_trial(2,0,P_STOP,j,TERMINATE,j,sl[j],MB_NONE);
  pool_trial(2,0,P_SHORT,0,ABI,2,U,MB_NONE);
  pool_trial(2,0,P_BAD_C,0,CHECK,6,REVEAL,1);
  pool_trial(2,0,P_OPEN,0,REJECT,7,OB,1);
  pool_trial(2,0,P_CUT,0,CHECK,7,OPEN,MB_NONE);
  pool_trial(2,0,P_LAST_F,0,CHECK,8,OPEN,MB_NONE);
  pool_trial(3,0,P_BAD_BIT,0,ABI,8,OB,MB_NONE);
  {
    static const unsigned stages[]={1,1,2,2,2,3},slots[]={B2,B2,CH,CK,CK,D};
    for(unsigned i=0;i<ELEMS(slots);i++)
      pool_trial(3,1,P_DIRECT,i,REJECT,stages[i],slots[i],0);
  }
}
static void pool_late(void) {
  pool_trial(2,0,P_LATE,1,ROUND,1,MB_NONE,MB_NONE);
  pool_trial(2,0,P_LATE,0,ROUND,9,OPEN,MB_NONE);
}
