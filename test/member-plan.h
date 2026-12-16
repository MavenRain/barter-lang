static void segment_cases(void) {
  static const unsigned rows[][7]={
    /* primary, variable size, destination, length, second slot, destination, length */
    {U,0,1,16384,T,MB_LOCAL,16512},{CH,0,1,8,Q,MB_LOCAL,16384},{CK,0,1,200,0,0,0},
    {CM,8,MB_CAST,8,OP,MB_LOCAL,16},{OB,64,1,258,0,0,0},{D,512,1,16,UB,MB_LOCAL,16},
    {WB,32,MB_LOCAL,1,0,0,0},{ZS,0,1,8,0,0,0},{GS,512,MB_CAST,8192,0,0,0},
    {GC,1024,MB_CAST,16384,0,0,0},{ON,288,MB_CAST,1152,0,0,0},
    {ATT,0,MB_CAST,24,0,0,0}
  };
  MbSegment seg[64];
  Member *m=owner(2,1);
  for(unsigned i=0;i<ELEMS(rows);i++) {
    const unsigned *p=rows[i];
    unsigned sc=p[4]?2:1,k=1+3*sc,len=k+p[3]+p[6];
    subcase=i;
    words[0]=sc; words[1]=p[2]; words[2]=p[0]; words[3]=p[3];
    words[4]=p[5]; words[5]=p[4]; words[6]=p[6];
    MUST(mb_segments(m,p[0],1,p[1],words,len,seg));
    MUST(seg[0].data==words+k && seg[0].slot==p[0] && seg[0].n==p[3] && seg[0].dest==p[2]);
    if(sc==2) {
      MUST(seg[1].data==words+k+p[3] && seg[1].n==p[6] && seg[1].slot==p[4] && seg[1].dest==p[5]);
      words[4]=1;
      MUST(!mb_segments(m,p[0],1,p[1],words,len,seg) && m->res.why==ABI);
      clear_reason(m);
      words[4]=MB_CAST;
      MUST(!mb_segments(m,p[0],1,p[1],words,len,seg) && m->res.why==ABI);
      clear_reason(m);
      words[4]=p[5];
    }
    for(unsigned j=0;j<3;j++) {
      uint32_t old=words[1+j];
      words[1+j]=j==0?(p[2]==MB_LOCAL?MB_CAST:MB_LOCAL):j==1?0:UINT32_MAX;
      MUST(!mb_segments(m,p[0],1,p[1],words,len,seg) && m->res.why==ABI);
      clear_reason(m); words[1+j]=old;
    }
    MUST(!mb_segments(m,p[0],1,p[1],words,len+1,seg));
    clear_reason(m);
  }
  drop(m);
}
static void segment_bad(void) {
  Member *m=owner(4,1);
  MbSegment seg[64];
  uint32_t z[35]={3,1,ZS,8,2,ZS,8,3,ZS,8};
  MUST(mb_segments(m,ZS,1,0,z,34,seg));
  for(unsigned i=0;i<34;i++) {
    MUST(!mb_segments(m,ZS,1,0,z,i,seg)); clear_reason(m);
  }
  z[4]=1; MUST(!mb_segments(m,ZS,1,0,z,34,seg)); clear_reason(m);
  z[4]=0; MUST(!mb_segments(m,ZS,1,0,z,34,seg)); clear_reason(m);
  z[4]=4; MUST(!mb_segments(m,ZS,1,0,z,34,seg)); clear_reason(m);
  z[0]=2; z[4]=2; MUST(!mb_segments(m,ZS,1,0,z,23,seg)); clear_reason(m);
  for(unsigned k=0;k<2;k++) {
    words[0]=64+k;
    for(unsigned i=0;i<65;i++) { words[3*i+1]=1; words[3*i+2]=ZS; words[3*i+3]=8; }
    MUST(!mb_segments(m,ZS,1,0,words,1+11*(64+k),seg)); clear_reason(m);
  }
  z[0]=0;
  MUST(!mb_segments(m,ZS,1,0,z,1,seg)); clear_reason(m);
  m->args.me=3;
  MUST(mb_segments(m,ZS,0,0,z,1,seg));
  MUST(!mb_segments(m,ZS,0,0,z,2,seg)); clear_reason(m);
  for(unsigned s=1;s<=16;s++) if(s!=ZS) {
    MUST(!mb_segments(m,s,0,0,z,1,seg)); clear_reason(m);
  }
  drop(m);
}
typedef struct {
  unsigned n,pf,stage,slot,batch,chunk,bt,counter,blocks,split,tail,mask;
  unsigned openings,raw,mul,cut,sac,combine,expected;
} Trace;
static int visit(void *v,const MbRound *r) {
  Trace *t=v;
  unsigned s=r->stage,k=r->slot,b=r->batch,c=r->chunk,n=t->n;
  const MbProfile *p=mb_profiles+t->pf;
  MUST(s>=t->stage && s<=17 && r->words && r->words<=MB_MAX);
  t->mask|=1u<<s;
  if(s==1) {
    MUST(k==(t->slot==B1?B2:B1) && b==0 && c<2 && c==t->raw/2);
    MUST(r->words==(k==B1?18944:35840));
    t->raw++;
  } else if(s==2 || s==4) {
    MUST(b==t->bt);
    if(k==CK) { MUST(t->slot==CH); t->bt++; }
    else if(k==CH) MUST(t->slot==U);
    else MUST(k==U && t->slot!=U && t->slot!=CH);
  } else if(s==3) {
    MUST(k==D && c==t->expected && r->rows<=512 && r->rows%32==0 && r->words==r->rows/32);
    t->expected+=r->rows;
  } else if(s==5 || s==6) {
    const unsigned ctr[]={0,2,1};
    MUST(t->counter<3 && b==ctr[t->counter]);
    if(k==REVEAL) { MUST(t->slot==CM && t->batch==b); t->counter++; }
    else MUST(k==CM && r->words==8);
  } else if(k==OB || k==OPEN) {
    unsigned pad=(r->rows+31)&~31u;
    MUST(r->rows && r->rows<=512);
    if(k==OB) MUST(r->words==4*pad+pad/32);
    else {
      MUST(t->slot==OB && b==t->batch && c==t->chunk && r->words==pad/32);
      if(s==7) MUST(b==t->cut++ && !c && r->rows==p->b);
      if(s==8) {
        unsigned width=(p->b*p->m+511)/512;
        MUST(b==1+t->sac/(width*3) && c==3*512*((t->sac/3)%width)+t->sac%3);
        t->sac++;
      }
      if(s==9) {
        unsigned width=(p->m+511)/512;
        MUST(b==1+t->combine/width && c==512*(t->combine%width));
        t->combine++;
      }
      if(s==10) { MUST(b==(t->mul/2)*512 && c==t->mul%2); t->mul++; }
      if(s==13) MUST(r->rows==3*p->h+p->a);
      if(s==14) MUST(r->rows==1 && r->words==1);
      t->openings++;
    }
  } else if(s==11) { MUST(k==ZS && r->words==8); t->tail++; }
  else if(s==12) {
    unsigned want=n*p->m-t->blocks,cap=n==4?512:1024;
    if(want>cap) want=cap;
    MUST(want && c==t->blocks && r->words==16*want && 2+n*r->words<=65536);
    if(k==GC) {
      MUST(t->slot==GS && t->chunk==c);
      t->blocks+=want;
      if(t->blocks%n) t->split++;
    } else MUST(k==GS);
  } else if(s==13) MUST((k==INPUT && r->words==2*p->a) || (k==ON && r->words==4*p->u));
  else if(s==14) MUST(k==RESULT && r->words==1);
  else if(s==15) MUST((k==PK && r->words==16) || (k==ATT && r->words==24));
  else if(s==16) MUST(k==FILL && r->words==24);
  else MUST(s==17 && k==DONE && r->words==4);
  t->stage=s; t->slot=k; t->batch=b; t->chunk=c;
  return 1;
}
static void schedule_cases(void) {
  const unsigned exp[3][5]={{1224,1248,24,1,1},{5730,5760,180,3,2},{394820,394848,24964,201,98}};
  for(unsigned n=2;n<=4;n++) for(unsigned pf=0;pf<=2;pf++) {
    const MbProfile *p=mb_profiles+pf;
    Trace t={0};
    MbCounts x;
    unsigned seen[32]={0},in,out;
    t.n=n; t.pf=pf; subcase=n*10+pf;
    MUST(mb_counts(n,pf,&x));
    MUST(x.r0==exp[pf][0] && x.r32==exp[pf][1] && x.v==exp[pf][2] &&
         x.a0==exp[pf][3] && x.b0==exp[pf][4] && x.arec==8*n-7 && x.wrec==x.arec+4);
    for(unsigned a=0;a<n;a++) for(unsigned b=0;b<n;b++) for(unsigned h=0;h<2;h++) {
      unsigned pc,j;
      MUST(mb_pair(n,a,b,h,&pc,&j)==(a!=b));
      if(a!=b) MUST(pc==a*n+b && j==128*pc+64*h && !seen[j/64]++);
    }
    MUST(mb_walk(n,pf,pf>0,visit,&t));
    MUST(t.raw==4 && t.bt==x.a0+x.b0 && t.expected==x.r32 && t.counter==3 &&
         t.tail==1 && t.blocks==n*p->m && t.slot==DONE && t.cut==3);
    MUST(t.mask==(pf?0x3fffeu:0x2fffeu));
    MUST(t.sac==3*(p->b-1)*((p->b*p->m+511)/512) &&
         t.combine==(p->b-1)*((p->m+511)/512) && t.mul==2*((p->m+511)/512));
    MUST(t.openings==5+t.sac+t.combine+t.mul);
    if(n==3 && pf==2) MUST(t.split);
    MUST(mb_eval_size(n,512,512,&in,&out) && in==3+512*(8+24*n) && out==512*(1+4*n));
    MUST(!mb_eval_size(n,513,0,&in,&out) && !mb_eval_size(n,4,5,&in,&out));
    for(unsigned i=0;i<512*25;i++) words[i]=i+1;
    for(unsigned r=1;r<=512;r++) {
      uint32_t last=((r+31)&~31u)-1;
      MUST(mb_pad(words,r,x.arec,readback,MB_MAX));
      MUST(!memcmp(words,readback,r*x.arec*4) &&
           !memcmp(words+(r-1)*x.arec,readback+last*x.arec,4*x.arec));
      for(unsigned j=r;j<=last;j++)
        MUST(!memcmp(words+(r-1)*x.arec,readback+j*x.arec,4*x.arec));
    }
    MUST(!mb_pad(words,0,x.arec,readback,MB_MAX) && !mb_pad(words,2,x.arec,readback,31*x.arec));
  }
}
static void coin_cases(void) {
  unsigned d;
  uint32_t x[20]={0};
  MUST(mb_coin(3,UINT32_MAX-1,&d) && d==2);
  MUST(!mb_coin(3,UINT32_MAX,&d) && mb_coin(2,UINT32_MAX,&d) && d==1);
  MUST(!mb_coin(0,0,&d) && !mb_coin(1,9,&d));
  for(unsigned n=2;n<=4;n++) {
    Member *m=owner(n,1);
    unsigned sum=0;
    for(unsigned j=0;j<n;j++) {
      x[0]=j+1; sum^=x[0];
      MUST(mb_open_c(m,j,x,4));
    }
    MUST(m->coin_c[0]==sum);
    for(unsigned j=0;j<n;j++) {
      x[0]=j+1;
      MUST(mb_open_c(m,j,x,4+4*n));
    }
    drop(m);
    m=owner(n,1);
    for(unsigned j=0;j<n;j++) MUST(mb_open_c(m,j,x,4));
    x[3]^=1;
    MUST(!mb_open_c(m,n-1,x,4+4*n) && m->res.why==CHECK);
    drop(m);
  }
}

/* Reverse descriptors and mark every payload boundary independently of
   the parser. The last ZS sender still receives from all lower parties. */
static void destination_cases(void) {
  MbSegment seg[64];
  for(unsigned n=2;n<=4;n++) for(unsigned me=0;me<n;me++) {
    Member *m=owner(n,1);
    m->args.me=me;
    for(unsigned zs=0;zs<2;zs++) {
      unsigned count=zs?n-1-me:n-1,slot=zs?12:8,len=zs?8:2064,start=1+3*count;
      words[0]=count;
      subcase=100*n+10*me+zs;
      for(unsigned i=0;i<count;i++) {
        unsigned dest=n-1-i;
        if(!zs && dest<=me) dest--;
        words[1+3*i]=dest; words[2+3*i]=slot; words[3+3*i]=len;
        for(unsigned j=0;j<len;j++) words[start+i*len+j]=10000*dest+j;
      }
      MUST(mb_segments(m,slot,0,512,words,start+len*count,seg));
      for(unsigned i=0;i<count;i++) {
        unsigned q=zs?me+i+1:i+(i>=me);
        MUST(seg[i].dest==q && seg[i].slot==slot && seg[i].n==len);
        for(unsigned j=0;j<len;j++) MUST(seg[i].data[j]==10000*q+j);
      }
      if(count) {
        unsigned old=words[1];
        words[1]=me;
        MUST(!mb_segments(m,slot,0,512,words,start+len*count,seg) && m->res.why==ABI);
        words[1]=old;
        MUST(!mb_segments(m,slot,0,512,words,start+len*count,seg) && m->res.why==ABI);
        clear_reason(m);
      }
    }
    drop(m);
  }
}

/* Number exchanges within each stage. These constants are from the
   design and the original circuit profiles, independent of mb_counts. */
typedef struct { unsigned n,pf,mode,pos,stage; } Position;
static int exchange(void *ctx,const MbRound *r) {
  static const unsigned spec[][8]={
    /* random, chosen, padded, cut, ANDs, input bits, private, public */
    {1,1,1248,9,15,6,2,4},{3,2,5760,6,159,21,8,13},
    {201,98,394848,4,24676,288,128,160}
  };
  Position *p=ctx;
  const unsigned *f=spec[p->pf];
  unsigned n=p->n,b=f[3],a=f[4],m=(a+511)/512,s=(b*a+511)/512,cap=n==4?512:1024;
  unsigned total[]={0,4,3*f[0],(f[2]+511)/512,3*f[1],2,4,6,6*s*(b-1),
                    2*m*(b-1),4*m,1,2*((n*a+cap-1)/cap),4,3,2,p->mode,1};
  unsigned j=p->pos++,stage=p->stage,slot=0,batch=0,chunk=0,rows=1,size=0;
  unsigned open=0;
  MUST(stage<=17 && r->stage==stage && j<total[stage]);
  subcase=10000*stage+j;
  switch(stage) {
    case 1: slot=256+j%2; chunk=j/2; rows=64; size=j%2?35840:18944; break;
    case 2: case 4: {
      const unsigned w[]={16384,8,200},cnt[]={4096,1,40};
      slot=1+2*(j%3); batch=j/3+(stage==4?f[0]:0);
      size=w[j%3]; rows=cnt[j%3]; break;
    }
    case 3: slot=9; chunk=j*512; rows=f[2]-chunk;
      if(rows>512) rows=512;
      size=rows/32; break;
    case 5: case 6:
      slot=j%2?258:6; batch=stage==5?0:2-j/2;
      size=j%2?(batch==0?16:batch==2?12:12+4*n):8; break;
    case 7: batch=j/2; open=b; break;
    case 8: batch=1+j/(6*s); chunk=1536*((j/6)%s)+(j/2)%3;
      open=b*a-512*((j/6)%s); break;
    case 9: batch=1+j/(2*m); chunk=512*((j/2)%m); open=a-chunk; break;
    case 10: batch=512*(j/4); chunk=(j/2)%2; open=a-batch; break;
    case 11: slot=12; size=8; break;
    case 12: slot=13+j%2; chunk=cap*(j/2); rows=n*a-chunk;
      if(rows>cap) rows=cap;
      size=16*rows; break;
    case 13:
      if(!j) { slot=260; size=rows=f[6]; }
      else if(j==3) { slot=15; rows=f[5]; size=4*rows; }
      else { open=f[7]; j--; }
      break;
    case 14: if(j==2) { slot=261; size=1; } else open=1; break;
    case 15: slot=j?16:262; size=j?24:16; break;
    case 16: slot=263; size=24; break;
    case 17: slot=264; size=4; break;
  }
  if(open) {
    rows=open>512?512:open;
    slot=j%2?259:8; size=(1+(rows-1)/32)*(j%2?1:129);
  }
  MUST(r->slot==slot && r->batch==batch && r->chunk==chunk &&
       r->rows==rows && r->words==size);
  if(p->pos==total[stage]) {
    p->pos=0; p->stage++;
    if(p->stage==16 && !p->mode) p->stage++;
  }
  return 1;
}
static void exchange_cases(void) {
  for(unsigned n=2;n<=4;n++) for(unsigned pf=0;pf<=2;pf++) for(unsigned mode=0;mode<2;mode++) {
    Position pos={n,pf,mode,0,1};
    int valid=pf || !mode;
    MUST(mb_walk(n,pf,mode,exchange,&pos)==valid && pos.stage==(valid?18u:1u) && !pos.pos);
  }
}
static void commitment_cases(void) {
  uint32_t v[4][20]={{0}};
  for(unsigned n=2;n<=4;n++) {
    for(unsigned i=0;i<n;i++) for(unsigned j=0;j<20;j++) v[i][j]=1u<<(i+j*4%28);
    for(unsigned bad=0;bad<4*n+4;bad++) {
      Member *m=owner(n,1);
      unsigned q=bad%n,k=4+4*n;
      subcase=100*n+bad;
      for(unsigned i=0;i<n-1;i++) MUST(mb_open_c(m,i,v[i],4));
      MUST(!mb_open_c(m,0,v[0],k) && m->res.why==CHECK);
      clear_reason(m);
      MUST(mb_open_c(m,n-1,v[n-1],4));
      for(unsigned j=0;j<4;j++) {
        uint32_t sum=0;
        for(unsigned i=0;i<n;i++) sum^=v[i][j];
        MUST(m->coin_c[j]==sum);
      }
      if(bad<4*n) {
        v[q][bad/n]^=1;
        MUST(!mb_open_c(m,q,v[q],k));
        v[q][bad/n]^=1;
      } else if(bad==4*n) MUST(!mb_open_c(m,q,v[q],4));
      else if(bad==4*n+1) {
        MUST(mb_open_c(m,q,v[q],k));
        MUST(!mb_open_c(m,q,v[q],k));
        q=(q+1)%n;
      } else MUST(!mb_open_c(m,q,v[q],bad==4*n+2?k-1:k+1));
      MUST(m->res.why==CHECK);
      MUST(!mb_open_c(m,q,v[q],k) && !(m->opened&(16<<q)));
      drop(m);
    }
  }
}
