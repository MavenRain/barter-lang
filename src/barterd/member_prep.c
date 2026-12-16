/* One member's preprocessing. All records are local, with other
   indices in ascending order. Only scheduled projections reach a link. */
#include "member.h"
#include <string.h>

typedef uint32_t Word;
typedef struct {
  Word send[35840],recv[35840];
  Word base[1024],t[16512],q[16384],ch[8],ub[16],wb[16];
} Pair;
typedef struct {
  Member *m;
  MbCounts c;
  unsigned n,me,width,b,gates;
  Word *raw,*x,*y,*z,*mask,*perm,*pool;
  size_t raw_words,pool_words;
  Pair pair[4];
  MbSegment seg[64];
  Word init[132],bits[128],coin[8],acc[28],cm[4][8],opened[4][20];
  Word deck[1024],next,at;
  Word batch[9][512*25],d[16],e[16],f[16];
} Prep;

static unsigned small(unsigned a,unsigned b) { return a<b?a:b; }
static unsigned lane(const Prep *p,unsigned q) { return 1+8*(q<p->me?q:q-1); }
static void copy(Word *to,const Word *from,unsigned count) {
  memcpy(to,from,count*sizeof *to);
}
static int begin(Prep *p,unsigned stage,unsigned slot) {
  Member *m=p->m;
  /* The previous round includes local checks after its last call. */
  if (m->res.why || !mb_time(m,ROUND,NULL)) return 0;
  m->res.stage=stage; m->res.slot=slot; m->res.peer=MB_NONE;
  return mb_deadline(m);
}
static int call(Prep *p,const char *name,unsigned count,unsigned expected) {
  return mb_call(p->m,MB_WRK,name,count,expected);
}
static int routed(Prep *p,const char *name,unsigned count,unsigned len,
                  unsigned slot,unsigned q,unsigned size) {
  return call(p,name,count,len) &&
         mb_segments(p->m,slot,q,size,p->m->buf->out,len,p->seg);
}
static int point(Prep *p,unsigned slot,unsigned batch,unsigned chunk,unsigned words) {
  MbTransfer t[4]={0};
  Member *m=p->m;
  unsigned me=p->me,n=p->n;
  if (words>35840) return mb_fail(m,ABI);
  for (unsigned q=0;q<n;q++) if (q!=me) {
    MbLink *l=m->link+q;
    unsigned send=batch,recv=batch;
    if (slot==B1 || slot==B2) {
      send=slot==B1?q*n+me:me*n+q;
      recv=slot==B1?me*n+q:q*n+me;
    }
    t[q].send=(MbFrame){POINT,me,q,me,m->res.stage,l->sent,slot,send,chunk,words};
    t[q].recv=(MbFrame){POINT,q,me,q,m->res.stage,l->received,slot,recv,chunk,words};
    t[q].out=p->pair[q].send; t[q].in=p->pair[q].recv;
  }
  if (!mb_pump(m,t)) return 0;
  m->res.slot=slot;
  return mb_time(m,ROUND,NULL);
}
static int base_ot(Prep *p) {
  Member *m=p->m;
  Word *a=m->buf->in,*out=m->buf->out;
  unsigned me=p->me,n=p->n;
  if (!begin(p,1,MB_NONE)) return 0;
  a[0]=n; a[1]=me;
  if (!call(p,"wkCotInit",2,132)) return 0;
  copy(p->init,out,132);
  for (unsigned i=0;i<128;i++) if (p->init[i]>1) return mb_fail(m,ABI);
  for (unsigned h=0;h<2;h++) {
    if (!begin(p,1,B1)) return 0;
    for (unsigned q=0;q<n;q++) if (q!=me) {
      copy(a,m->pub+4,8); a[8]=128*(q*n+me)+64*h; a[9]=64;
      copy(a+10,p->init+64*h,64);
      if (!call(p,"wkBotRecv1",74,18944)) return 0;
      copy(p->pair[q].send,out,18944);
    }
    if (!point(p,B1,0,h,18944) || !begin(p,1,B2)) return 0;
    for (unsigned q=0;q<n;q++) if (q!=me) {
      copy(a,m->pub+4,8); a[8]=128*(me*n+q)+64*h; a[9]=64;
      copy(a+10,p->pair[q].recv,18944);
      m->res.peer=q;
      if (!call(p,"wkBotSend",18954,35840)) return 0;
      m->res.peer=MB_NONE;
      copy(p->pair[q].send,out,35840);
    }
    if (!point(p,B2,0,h,35840)) return 0;
    for (unsigned q=0;q<n;q++) if (q!=me) {
      copy(a,m->pub+4,8); a[8]=128*(q*n+me)+64*h; a[9]=64;
      copy(a+10,p->init+64*h,64); copy(a+74,p->pair[q].recv,35840);
      m->res.peer=q;
      if (!call(p,"wkBotRecv2",35914,512)) return 0;
      m->res.peer=MB_NONE;
      copy(p->pair[q].base+512*h,out,512);
    }
  }
  return mb_time(m,ROUND,NULL);
}

static void pack(const Prep *p,Word *dst,const Word *rows,unsigned count) {
  memset(dst,0,4*((count+31)/32));
  for (unsigned i=0;i<count;i++) dst[i/32]|=rows[i*p->width]<<(i%32);
}
static void unpack(const Prep *p,Word *rows,const Word *src,unsigned count) {
  for (unsigned i=0;i<count;i++) rows[i*p->width]=(src[i/32]>>(i%32))&1;
}
static void fields(const Prep *p,Word *dst,const Word *rows,unsigned col,unsigned count) {
  for (unsigned i=0;i<count;i++) copy(dst+4*i,rows+i*p->width+col,4);
}
static void cot_args(const Prep *p,Word *a,unsigned q,unsigned bt) {
  a[0]=p->n; a[1]=p->me; a[2]=q; a[3]=bt; a[4]=4096; a[5]=40;
}
static int cot(Prep *p,unsigned stage,unsigned j) {
  Member *m=p->m;
  unsigned bt=stage==2?j:p->c.a0+j,n=p->n,w=p->width;
  unsigned len=stage==2?p->c.v+2*p->c.r32+128:p->c.r32;
  unsigned first=j*4056,used=small(4056,len-first);
  Word *rows=(stage==2?p->raw:p->z)+first*w;
  Word *a=m->buf->in,*out=m->buf->out;
  if (!begin(p,stage,U)) return 0;
  if (stage==2) {
    a[0]=1; a[1]=bt*4096; a[2]=4096;
    if (!call(p,"wkTnRand",3,128)) return 0;
    copy(p->bits,out,128);
    p->bits[126]&=0xffffffu; p->bits[127]=0;
    unpack(p,rows,p->bits,used);
  } else {
    memset(p->bits,0,sizeof p->bits);
    pack(p,p->bits,rows,used);
  }
  for (unsigned q=0;q<n;q++) if (q!=p->me) {
    copy(a,m->pub+4,8); cot_args(p,a+8,q,bt); copy(a+14,p->bits,128);
    if (!routed(p,"wkCotR1",142,7+16384+16512,U,q,4096)) return 0;
    copy(p->pair[q].send,p->seg[0].data,16384);
    copy(p->pair[q].t,p->seg[1].data,16512);
  }
  if (!point(p,U,bt,0,16384) || !begin(p,stage,CH)) return 0;
  for (unsigned q=0;q<n;q++) if (q!=p->me) {
    Pair *v=p->pair+q;
    cot_args(p,a,q,bt); copy(a+6,v->base,1024); copy(a+1030,v->recv,16384);
    m->res.peer=q;
    if (!routed(p,"wkCotS1",17414,7+8+16384,CH,q,4096)) return 0;
    m->res.peer=MB_NONE;
    copy(v->send,p->seg[0].data,8); copy(v->ch,v->send,8);
    copy(v->q,p->seg[1].data,16384);
  }
  if (!point(p,CH,bt,0,8) || !begin(p,stage,CK)) return 0;
  for (unsigned q=0;q<n;q++) if (q!=p->me) {
    Pair *v=p->pair+q;
    cot_args(p,a,q,bt); copy(a+6,v->recv,8); copy(a+14,v->t,16512);
    m->res.peer=q;
    if (!routed(p,"wkCotR2",16526,204,CK,q,40)) return 0;
    m->res.peer=MB_NONE;
    copy(v->send,p->seg[0].data,200);
  }
  if (!point(p,CK,bt,0,200)) return 0;
  for (unsigned q=0;q<n;q++) if (q!=p->me) {
    Pair *v=p->pair+q;
    cot_args(p,a,q,bt); copy(a+6,v->ch,8); copy(a+14,v->q,16384);
    copy(a+16398,v->recv,200);
    m->res.peer=q;
    if (!call(p,"wkCotS2",16598,1) || out[0]!=4056) return mb_fail(m,ABI);
    m->res.peer=MB_NONE;
  }
  for (unsigned q=0;q<n;q++) if (q!=p->me) {
    Word *dst=rows+lane(p,q);
    for (unsigned i=0;i<used;i++) {
      copy(dst+i*w,p->pair[q].t+4*i,4);
      copy(dst+i*w+4,p->pair[q].q+4*i,4);
    }
    if (!mb_time(m,ROUND,NULL)) return 0;
  }
  return 1;
}

static int triples(Prep *p,unsigned off,unsigned t) {
  Member *m=p->m;
  unsigned nw=t/32,n=p->n,me=p->me,pos;
  Word *a=m->buf->in,*x=p->x+off*p->width,*y=p->y+off*p->width;
  if (!begin(p,3,D)) return 0;
  for (unsigned q=0;q<n;q++) if (q!=me) {
    a[0]=n; a[1]=me; a[2]=q; a[3]=off; a[4]=t;
    fields(p,a+5,x,lane(p,q)+4,t); pack(p,a+5+4*t,y,t);
    if (!routed(p,"wkTriD",5+4*t+nw,7+2*nw,D,q,t)) return 0;
    copy(p->pair[q].send,p->seg[0].data,nw);
    copy(p->pair[q].ub,p->seg[1].data,nw);
  }
  if (!point(p,D,0,off,nw)) return 0;
  for (unsigned q=0;q<n;q++) if (q!=me) {
    a[0]=n; a[1]=me; a[2]=q; a[3]=off; a[4]=t;
    fields(p,a+5,x,lane(p,q),t); pack(p,a+5+4*t,x,t);
    copy(a+5+4*t+nw,p->pair[q].recv,nw);
    m->res.peer=q;
    if (!routed(p,"wkTriW",5+4*t+2*nw,4+nw,WB,q,t)) return 0;
    m->res.peer=MB_NONE;
    copy(p->pair[q].wb,p->seg[0].data,nw);
  }
  a[0]=n; a[1]=me; a[2]=t;
  pack(p,a+3,x,t); pack(p,a+3+nw,y,t); pos=3+2*nw;
  for (unsigned q=0;q<n;q++) if (q!=me) { copy(a+pos,p->pair[q].wb,nw); pos+=nw; }
  for (unsigned q=0;q<n;q++) if (q!=me) { copy(a+pos,p->pair[q].ub,nw); pos+=nw; }
  if (!call(p,"wkTriZ",pos,nw)) return 0;
  unpack(p,p->z+off*p->width,m->buf->out,t);
  return mb_time(m,ROUND,NULL);
}

/* Commit first, save all CMs, then and only then expose OP. All n
   openings, including self, go through the guest before use. */
static int barrier(Prep *p,unsigned ctr) {
  Member *m=p->m;
  unsigned n=p->n,k=ctr==0?8:ctr==2?4:4+4*n,stage=ctr?6:5;
  Word *a=m->buf->in;
  MbRound r={stage,CM,ctr,0,1,8};
  if (!begin(p,stage,CM)) return 0;
  if (!ctr) {
    a[0]=2; a[1]=0; a[2]=512;
    if (!call(p,"wkTnRand",3,16)) return 0;
  }
  copy(a,m->pub+4,8); a[8]=n; a[9]=p->me; a[10]=ctr;
  if (ctr==1) {
    copy(a+11,m->coin_c,4); copy(a+15,p->acc,p->width+3);
    if (!routed(p,"wkTnBitZ",18+p->width,23+k,CM,0,k)) return 0;
  } else {
    a[11]=k; copy(a+12,ctr?p->acc:m->buf->out,k);
    if (!routed(p,"wkTnCommit",12+k,23+k,CM,0,k)) return 0;
  }
  if (!mb_broadcast(m,&r,p->seg[0].data)) return 0;
  for (unsigned i=0;i<n;i++) copy(p->cm[i],m->cast->origin[i],8);
  if (!mb_time(m,ROUND,NULL) || !begin(p,stage,REVEAL)) return 0;
  r.slot=REVEAL; r.words=k+8;
  if (!mb_broadcast(m,&r,p->seg[1].data)) return 0;
  for (unsigned i=0;i<n;i++) {
    copy(a,m->pub+4,8); a[8]=n; a[9]=p->me; a[10]=i; a[11]=ctr; a[12]=k;
    copy(a+13,p->cm[i],8); copy(a+21,m->cast->origin[i],k+8);
    m->res.peer=i==p->me?MB_NONE:i;
    if (!call(p,"wkTnOpen",29+k,k)) return 0;
    copy(p->opened[i],m->buf->out,k);
  }
  for (unsigned i=0;i<n;i++) {
    m->res.peer=i==p->me?MB_NONE:i;
    if (ctr) {
      if (!mb_open_c(m,i,p->opened[i],k)) return 0;
    } else {
      for (unsigned j=0;j<8;j++) p->coin[j]^=p->opened[i][j];
    }
  }
  m->res.peer=MB_NONE;
  return mb_time(m,ROUND,NULL);
}
static int accumulate(Prep *p,const Word *rows,unsigned base,unsigned count,unsigned mask) {
  Word *a=p->m->buf->in;
  unsigned width=p->width+3;
  for (unsigned off=0;off<count;off+=256) {
    unsigned k=small(256,count-off);
    if (!begin(p,6,MB_NONE)) return 0;
    a[0]=p->n; a[1]=p->me; a[2]=base+off; a[3]=k; a[4]=mask;
    copy(a+5,p->coin,8); copy(a+13,p->acc,width);
    copy(a+13+width,rows+off*p->width,k*p->width);
    if (!call(p,"wkTnBitAcc",13+width+k*p->width,width)) return 0;
    copy(p->acc,p->m->buf->out,width);
  }
  return 1;
}
static int check_bits(Prep *p) {
  unsigned n=p->n,v=p->c.v,r=p->c.r32,pos=2;
  Word *a=p->m->buf->in;
  if (!barrier(p,0) || !accumulate(p,p->raw,0,v,0) || !accumulate(p,p->x,v,r,0) ||
      !accumulate(p,p->y,v+r,r,0) || !accumulate(p,p->z,v+2*r,r,0) ||
      !accumulate(p,p->mask,0,128,1) || !barrier(p,2) || !barrier(p,1)) return 0;
  a[0]=n; a[1]=p->me;
  for (unsigned i=0;i<n;i++) { copy(a+pos,p->opened[i],4+4*n); pos+=4+4*n; }
  for (unsigned q=0;q<n;q++) if (q!=p->me) {
    copy(a+pos,p->acc+lane(p,q)+7,4); pos+=4;
  }
  if (!call(p,"wkTnBitChk",pos,1)) return 0;
  return p->m->buf->out[0]==1 || mb_fail(p->m,ABI);
}

static int opening(Prep *p,Word *rows,unsigned count,Word *bits,unsigned batch,unsigned chunk) {
  Member *m=p->m;
  unsigned n=p->n,me=p->me,nw=(count+31)/32,t=32*nw,words=129*nw;
  unsigned pos=4+nw,j=0;
  MbRound r={m->res.stage,OPEN,batch,chunk,count,nw};
  Word *a=m->buf->in;
  m->res.slot=OB;
  if (!mb_pad(rows,count,p->width,rows,512*25)) return mb_fail(m,ABI);
  a[0]=n; a[1]=me; a[2]=t; a[3]=MB_CAST;
  pack(p,bits,rows,t); copy(a+4,bits,nw);
  for (unsigned q=0;q<n;q++) if (q!=me) {
    fields(p,a+pos,rows,lane(p,q),t); pos+=4*t;
  }
  if (!routed(p,"wkTnOpenOut",pos,1+(n-1)*(3+words),OB,0,t)) return 0;
  for (unsigned q=0;q<n;q++) if (q!=me) copy(p->pair[q].send,p->seg[j++].data,words);
  if (!point(p,OB,batch,chunk,words)) return 0;
  for (unsigned q=0;q<n;q++) if (q!=me) {
    a[0]=n; a[1]=me; a[2]=q; a[3]=t;
    copy(a+4,p->pair[q].recv,words);
    fields(p,a+4+words,rows,lane(p,q)+4,t);
    m->res.peer=q;
    if (!call(p,"wkTnOpenChk",4+words+4*t,nw)) return 0;
    for (unsigned i=0;i<nw;i++) bits[i]^=m->buf->out[i];
    m->res.peer=MB_NONE;
  }
  return mb_broadcast(m,&r,bits);
}

/* Stages 10, 13 and 14 use the same authenticated opening. Work on
   a private copy so that padding never overwrites adjacent records. */
int mb_open_rows(Member *m,const Word *rows,unsigned count,Word *bits,
                 unsigned batch,unsigned chunk) {
  Prep *p;
  MbCounts c;
  int ok;
  if (m->res.why || !count || count>512 || !rows || !bits ||
      !mb_counts(m->args.n,m->args.pf,&c) || m->args.me>=m->args.n ||
      (m->res.stage!=10 && m->res.stage!=13 && m->res.stage!=14))
    return mb_fail(m,ABI);
  if (!mb_time(m,ROUND,NULL)) return 0;
  p=mb_alloc(m,sizeof *p);
  if (!p) return 0;
  p->m=m; p->n=m->args.n; p->me=m->args.me; p->width=c.arec;
  copy(p->batch[0],rows,count*p->width);
  ok=opening(p,p->batch[0],count,bits,batch,chunk);
  mb_release(m,p,sizeof *p);
  return ok && mb_time(m,ROUND,NULL);
}

static int uniform(Prep *p,unsigned kind,unsigned h,Word *x) {
  Word *a=p->m->buf->in;
  if (h==1) { *x=0; return 1; }
  do {
    if (p->at==1024) {
      if (p->next>UINT32_MAX-1024) return mb_fail(p->m,ABI);
      a[0]=kind; a[1]=p->next; a[2]=1024; copy(a+3,p->coin,8);
      if (!call(p,"wkTnCoins",11,1024)) return 0;
      copy(p->deck,p->m->buf->out,1024); p->at=0; p->next+=1024;
    }
  } while (!mb_coin(h,p->deck[p->at++],x));
  return 1;
}
static void swap_index(Word *a,Word *b) { Word x=*a; *a=*b; *b=x; }
static int cut(Prep *p) {
  unsigned n=p->c.r0,b=p->b,w=p->width;
  Word *raw[3]={p->x,p->y,p->z},*bits[3]={p->d,p->e,p->f},index;
  if (!begin(p,7,OB)) return 0;
  for (unsigned i=0;i<n;i++) {
    p->perm[i]=i;
    if (!(i%4096) && !mb_time(p->m,ROUND,NULL)) return 0;
  }
  p->at=1024;
  for (unsigned i=0;i<b;i++) {
    if (!uniform(p,2,n-i,&index)) return 0;
    swap_index(p->perm+i,p->perm+i+index);
  }
  for (unsigned j=0;j<3;j++) {
    if (j && !begin(p,7,OB)) return 0;
    for (unsigned i=0;i<b;i++) copy(p->batch[0]+i*w,raw[j]+p->perm[i]*w,w);
    if (!opening(p,p->batch[0],b,bits[j],j,0)) return 0;
  }
  if (((p->d[0]&p->e[0])^p->f[0])&((1u<<b)-1)) return mb_fail(p->m,CHECK);
  p->next=0; p->at=1024;
  if (!begin(p,7,MB_NONE)) return 0;
  for (unsigned h=n-b;h>1;h--) {
    if (!uniform(p,3,h,&index)) return 0;
    swap_index(p->perm+b+h-1,p->perm+b+index);
  }
  return mb_time(p->m,ROUND,NULL);
}

/* One peer projection at a time. Rows 0..2 are the retained x,y,z,
   rows 3..5 the candidate. 6..8 are scratch. No bit disagreement
   across peer projections can reach the next opening. */
static int bucket(Prep *p,unsigned count,unsigned dst,unsigned arity,
                  unsigned first,unsigned second,unsigned third,unsigned fourth) {
  Member *m=p->m;
  unsigned idx[4]={first,second,third,fourth};
  unsigned nw=(count+31)/32,t=32*nw,w=p->width,stride=nw+8*t;
  Word *a=m->buf->in,*out=m->buf->out,*rows=p->batch[dst];
  const char *name=arity==2?"wkBkDE":arity==3?"wkBkComb":"wkBkF";
  int have=0;
  for (unsigned i=0;i<arity;i++)
    if (!mb_pad(p->batch[idx[i]],count,w,p->batch[idx[i]],512*25)) return mb_fail(m,ABI);
  for (unsigned q=0;q<p->n;q++) if (q!=p->me) {
    unsigned col=lane(p,q),pos=4;
    a[0]=p->n; a[1]=p->me; a[2]=q; a[3]=t;
    if (arity>=3) { copy(a+pos,p->d,nw); pos+=nw; }
    if (arity==4) { copy(a+pos,p->e,nw); pos+=nw; }
    for (unsigned i=0;i<arity;i++) {
      const Word *r=p->batch[idx[i]];
      pack(p,a+pos,r,t); fields(p,a+pos+nw,r,col,t);
      fields(p,a+pos+nw+4*t,r,col+4,t); pos+=stride;
    }
    if (!call(p,name,pos,stride)) return 0;
    if (have) {
      pack(p,p->bits,rows,t);
      if (memcmp(p->bits,out,4*nw)) return mb_fail(m,ABI);
    } else { unpack(p,rows,out,t); have=1; }
    for (unsigned i=0;i<t;i++) {
      copy(rows+i*w+col,out+nw+4*i,4);
      copy(rows+i*w+col+4,out+nw+4*t+4*i,4);
    }
  }
  return mb_time(m,ROUND,NULL);
}
static void gather(Prep *p,unsigned dst,unsigned off,unsigned count,unsigned j,int combine) {
  unsigned b=p->b,w=p->width;
  for (unsigned i=0;i<count;i++) {
    unsigned k=combine?((off+i)*b+j)*b:(off+i)*b+j;
    unsigned pos=p->perm[b+k]*w;
    copy(p->batch[dst]+i*w,p->x+pos,w);
    copy(p->batch[dst+1]+i*w,p->y+pos,w);
    copy(p->batch[dst+2]+i*w,p->z+pos,w);
  }
}
static int sacrifice(Prep *p) {
  unsigned total=p->gates*p->b;
  for (unsigned j=1;j<p->b;j++) for (unsigned off=0;off<total;off+=512) {
    unsigned k=small(512,total-off);
    if (!begin(p,8,OB)) return 0;
    gather(p,0,off,k,0,0); gather(p,3,off,k,j,0);
    if (!bucket(p,k,6,2,0,3,0,0) || !opening(p,p->batch[6],k,p->d,j,3*off) ||
        !begin(p,8,OB) || !bucket(p,k,7,2,1,4,0,0) ||
        !opening(p,p->batch[7],k,p->e,j,3*off+1) ||
        !begin(p,8,OB) || !bucket(p,k,8,4,2,5,1,0) ||
        !opening(p,p->batch[8],k,p->f,j,3*off+2)) return 0;
    for (unsigned i=0;i<k;i++)
      if ((p->f[i/32]>>(i%32))&1) return mb_fail(p->m,CHECK);
  }
  return 1;
}
static int combine(Prep *p,unsigned masks) {
  unsigned w=p->width;
  Word *result=p->pool+masks*w;
  for (unsigned j=1;j<p->b;j++) for (unsigned off=0;off<p->gates;off+=512) {
    unsigned k=small(512,p->gates-off);
    if (!begin(p,9,OB)) return 0;
    if (j==1) gather(p,0,off,k,0,1);
    else for (unsigned i=0;i<k;i++) for (unsigned d=0;d<3;d++)
      copy(p->batch[d]+i*w,result+(3*(off+i)+d)*w,w);
    gather(p,3,off,k,j,1);
    if (!bucket(p,k,6,2,1,4,0,0) || !opening(p,p->batch[6],k,p->d,j,off) ||
        !bucket(p,k,7,2,0,3,0,0) || !bucket(p,k,8,3,2,5,3,0)) return 0;
    for (unsigned i=0;i<k;i++) {
      Word *dst=result+3*(off+i)*w;
      copy(dst,p->batch[7]+i*w,w);
      copy(dst+w,p->batch[1]+i*w,w);
      copy(dst+2*w,p->batch[8]+i*w,w);
    }
    if (!mb_time(p->m,ROUND,NULL)) return 0;
  }
  copy(p->pool,p->raw,masks*w);
  return mb_time(p->m,ROUND,NULL);
}
static int preprocess(Prep *p) {
  Member *m=p->m;
  const MbProfile *pf=mb_profiles+m->args.pf;
  unsigned masks=pf->u+pf->m;
  uint64_t raw,kept;
  p->n=m->args.n; p->me=m->args.me;
  if (!mb_counts(p->n,m->args.pf,&p->c) || p->me>=p->n) return mb_fail(m,ABI);
  p->width=p->c.arec; p->b=pf->b; p->gates=pf->m;
  raw=(p->c.v+3ULL*p->c.r32+128)*p->width;
  kept=(masks+3ULL*pf->m)*p->width;
  if (raw>UINT32_MAX || raw>SIZE_MAX/4 || kept>SIZE_MAX/4 || (uint64_t)p->c.r0*4>SIZE_MAX)
    return mb_fail(m,MEMORY);
  p->raw_words=(size_t)raw; p->pool_words=(size_t)kept;
  p->raw=mb_alloc(m,4*p->raw_words);
  if (!p->raw) return 0;
  p->perm=mb_alloc(m,4*(size_t)p->c.r0);
  if (!p->perm) return 0;
  p->pool=mb_alloc(m,4*p->pool_words);
  if (!p->pool) return 0;
  p->x=p->raw+p->c.v*p->width;
  p->y=p->x+p->c.r32*p->width;
  p->mask=p->y+p->c.r32*p->width;
  p->z=p->mask+128*p->width;
  if (!base_ot(p)) return 0;
  for (unsigned i=0;i<p->c.a0;i++) if (!cot(p,2,i)) return 0;
  for (unsigned i=0;i<p->c.r32;i+=512)
    if (!triples(p,i,small(512,p->c.r32-i))) return 0;
  for (unsigned i=0;i<p->c.b0;i++) if (!cot(p,4,i)) return 0;
  return check_bits(p) && cut(p) && sacrifice(p) && combine(p,masks);
}
int mb_preprocess(Member *m) {
  Prep *p;
  Word *pool;
  size_t words;
  int ok;
  if (m->res.why || !m->ready || !m->seeded || m->args.pf>2 ||
      !m->buf || m->pool || m->revealed || m->committed || m->drained) return mb_fail(m,ABI);
  m->ready=0;
  m->res.stage=1; m->res.peer=m->res.slot=MB_NONE;
  if (!mb_deadline(m)) return 0;
  p=mb_alloc(m,sizeof *p);
  if (!p) return 0;
  p->m=m;
  ok=preprocess(p);
  mb_release(m,p->raw,p->raw_words*4);
  mb_release(m,p->perm,(size_t)p->c.r0*4);
  mb_wipe(m->buf,sizeof *m->buf);
  if (m->cast) mb_wipe(m->cast,sizeof *m->cast);
  mb_wipe(m->c,sizeof m->c);
  mb_wipe(m->coin_c,sizeof m->coin_c);
  mb_release_vm(m->vm+MB_WRK);
  pool=p->pool;
  words=p->pool_words;
  mb_release(m,p,sizeof *p);
  if (!ok || !mb_time(m,ROUND,NULL)) {
    mb_release(m,pool,words*4);
    return 0;
  }
  m->pool=pool;
  m->pool_words=words;
  return 1;
}
