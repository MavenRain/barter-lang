/* Pure public scheduling. A visit describes one exchange across the
   applicable links. No pool, wire material or transport lives here. */
#include "member.h"
#include <string.h>

int mb_counts(unsigned n,unsigned pf,MbCounts *x) {
  uint64_t r,b,m;
  const MbProfile *p;
  if (pf>2 || n<2 || n>4) return 0;
  p=mb_profiles+pf;
  b=p->b; m=p->m; r=b*b*m+b;
  if (r>UINT32_MAX-31 || p->u+m>UINT32_MAX-3) return 0;
  x->r0=(uint32_t)r; x->r32=(uint32_t)(r+31)&~31u;
  x->v=(uint32_t)(p->u+m+3)&~3u;
  x->a0=(uint32_t)((x->v+2ULL*x->r32+128+4055)/4056);
  x->b0=(uint32_t)((x->r32+4055ULL)/4056);
  x->arec=1+8*(n-1); x->wrec=x->arec+4;
  return 1;
}
int mb_pair(unsigned n,unsigned a,unsigned b,unsigned half,unsigned *pc,unsigned *j0) {
  if (n<2 || n>4 || a>=n || b>=n || a==b || half>1) return 0;
  *pc=a*n+b; *j0=128*(*pc)+64*half;
  return 1;
}
int mb_pad(const uint32_t *src,unsigned r,unsigned stride,uint32_t *dst,size_t cap) {
  unsigned t,j;
  if (!r || r>512 || !stride || stride>29) return 0;
  t=(r+31)&~31u;
  if (t*stride>cap) return 0;
  memmove(dst,src,4*r*stride);
  for (j=r;j<t;j++) memcpy(dst+j*stride,dst+(r-1)*stride,4*stride);
  return 1;
}
/* A bound of one is handled by the caller without drawing a word. */
int mb_coin(uint32_t h,uint32_t word,uint32_t *out) {
  const uint64_t width=1ULL<<32;
  if (h<=1 || word>=width-width%h) return 0;
  *out=word%h;
  return 1;
}
int mb_eval_size(unsigned n,unsigned cnt,unsigned ands,unsigned *in,unsigned *out) {
  if (n<2 || n>4 || !cnt || cnt>512 || ands>cnt) return 0;
  *in=3+cnt*(4+8*n)+ands*(16*n+4);
  *out=cnt*(1+4*n);
  return *in<=MB_MAX && *out<=MB_MAX;
}
typedef struct { MbVisit visit; void *ctx; } Plan;
static int step(Plan *p,unsigned stage,unsigned slot,unsigned batch,unsigned chunk,
                unsigned rows,unsigned words) {
  MbRound r={stage,slot,batch,chunk,rows,words};
  return words && words<=MB_MAX && p->visit(p->ctx,&r);
}
static unsigned part(unsigned left) { return left>512?512:left; }
static int cot(Plan *p,unsigned s,unsigned bt) {
  return step(p,s,U,bt,0,4096,16384) && step(p,s,CH,bt,0,1,8) && step(p,s,CK,bt,0,40,200);
}
static int barrier(Plan *p,unsigned s,unsigned ctr,unsigned k) {
  return step(p,s,CM,ctr,0,1,8) && step(p,s,REVEAL,ctr,0,1,k+8);
}
static int opening(Plan *p,unsigned stage,unsigned batch,unsigned chunk,unsigned rows) {
  unsigned packed=(rows+31)/32;
  return rows && rows<=512 && step(p,stage,OB,batch,chunk,rows,129*packed) &&
         step(p,stage,OPEN,batch,chunk,rows,packed);
}
int mb_walk(unsigned n,unsigned pf,unsigned mode,MbVisit visit,void *ctx) {
  Plan plan={visit,ctx},*p=&plan;
  MbCounts x;
  unsigned i,j,k,rows,blocks,b,m;
  const MbProfile *a;
  if (!visit || !mb_counts(n,pf,&x) || mode>1 || (mode && !pf)) return 0;
  a=mb_profiles+pf; b=a->b; m=a->m;
  /* Stage 1 batch is specialized per directed pair by mb_pair. */
  for (i=0;i<2;i++)
    if (!step(p,1,B1,0,i,64,18944) || !step(p,1,B2,0,i,64,35840)) return 0;
  for (i=0;i<x.a0;i++) if (!cot(p,2,i)) return 0;
  for (i=0;i<x.r32;i+=512) {
    rows=part(x.r32-i);
    if (!step(p,3,D,0,i,rows,rows/32)) return 0;
  }
  for (i=0;i<x.b0;i++) if (!cot(p,4,x.a0+i)) return 0;
  if (!barrier(p,5,0,8) || !barrier(p,6,2,4) || !barrier(p,6,1,4+4*n)) return 0;
  for (i=0;i<3;i++) if (!opening(p,7,i,0,b)) return 0;
  for (j=1;j<b;j++)
    for (i=0;i<b*m;i+=512)
      for (k=0;k<3;k++) if (!opening(p,8,j,3*i+k,part(b*m-i))) return 0;
  for (j=1;j<b;j++)
    for (i=0;i<m;i+=512) if (!opening(p,9,j,i,part(m-i))) return 0;
  for (i=0;i<m;i+=512)
    for (k=0;k<2;k++) if (!opening(p,10,i,k,part(m-i))) return 0;
  if (!step(p,11,ZS,0,0,1,8)) return 0;
  for (i=0;i<n*m;i+=blocks) {
    unsigned cap=n==4?512:1024;
    blocks=n*m-i;
    if (blocks>cap) blocks=cap;
    if (2+n*16*blocks>MB_MAX || !step(p,12,GS,0,i,blocks,16*blocks) ||
        !step(p,12,GC,0,i,blocks,16*blocks)) return 0;
  }
  return step(p,13,INPUT,0,0,2*a->a,2*a->a) && opening(p,13,0,0,3*a->h+a->a) &&
         step(p,13,ON,0,0,a->u,4*a->u) && opening(p,14,0,0,1) &&
         step(p,14,RESULT,0,0,1,1) && step(p,15,PK,0,0,1,16) &&
         step(p,15,ATT,0,0,1,24) && (!mode || step(p,16,FILL,0,0,1,24)) &&
         step(p,17,DONE,0,0,1,4);
}

/* The first result of a call determines the complete set of required
   (destination, slot, size) descriptors. An explicit peer is never self. */
static unsigned expected(unsigned n,unsigned me,unsigned slot,unsigned q,
                         unsigned size,MbSegment *e) {
  unsigned i,k=0;
  if (slot==U || slot==CH || slot==CK || slot==D)
    if (q>=n || q==me) return 0;
  if ((slot==OB || slot==D || slot==WB) && (!size || size>512 || size%32)) return 0;
#define SEG(dst,id,len) do { e[k].dest=(dst); e[k].slot=(id); e[k].n=(len); k++; } while (0)
  switch (slot) {
    case U: SEG(q,U,16384); SEG(MB_LOCAL,T,16512); break;
    case CH: SEG(q,CH,8); SEG(MB_LOCAL,Q,16384); break;
    case CK: SEG(q,CK,200); break;
    case CM:
      if (size!=4 && size!=8 && size!=4+4*n) return 0;
      SEG(MB_CAST,CM,8); SEG(MB_LOCAL,OP,size+8); break;
    case OB:
      for (i=0;i<n;i++) if (i!=me) SEG(i,OB,size/32+4*size);
      break;
    case D: SEG(q,D,size/32); SEG(MB_LOCAL,UB,size/32); break;
    case WB: SEG(MB_LOCAL,WB,size/32); break;
    case ZS:
      for (i=me+1;i<n;i++) SEG(i,ZS,8);
      break;
    case GS: case GC:
      if (!size || size>(n==4?512u:1024u) || 2+n*16*size>MB_MAX) return 0;
      SEG(MB_CAST,slot,16*size); break;
    case ON:
      if (size!=6 && size!=21 && size!=288) return 0;
      SEG(MB_CAST,ON,4*size); break;
    case ATT: SEG(MB_CAST,ATT,24); break;
    default: return 0;
  }
#undef SEG
  return k;
}
int mb_segments(Member *m,unsigned slot,unsigned q,unsigned size,const uint32_t *b,
                size_t len,MbSegment out[64]) {
  MbSegment e[4]={{0}};
  unsigned i,j,k,n=m->args.n,me=m->args.me;
  size_t off;
  if (m->res.why!=OK) return 0;
  if (!len || len>MB_MAX || n<2 || n>4 || me>=n) return mb_fail(m,ABI);
  if (slot==ZS && me==n-1) return (len==1 && !b[0]) || mb_fail(m,ABI);
  k=expected(n,me,slot,q,size,e);
  if (!b[0] || b[0]>64 || b[0]!=k || 1+3*k>len) return mb_fail(m,ABI);
  off=1+3*k;
  for (i=0;i<k;i++) {
    const uint32_t *s=b+1+3*i;
    for (j=0;j<k;j++) if (e[j].dest==s[0] && e[j].slot==s[1]) break;
    if (j==k || e[j].data || s[2]!=e[j].n || s[2]>len-off) return mb_fail(m,ABI);
    e[j].data=b+off;
    off+=s[2];
  }
  if (off!=len) return mb_fail(m,ABI);
  memcpy(out,e,k*sizeof *out);
  return 1;
}

/* record the four-word projection opened at ctr 2, then check the
   corresponding prefix of each independently verified ctr 1 opening. */
int mb_open_c(Member *m,unsigned origin,const uint32_t *w,size_t len) {
  unsigned n=m->args.n,flag,i;
  if (m->res.why!=OK) return 0;
  if (n>4 || origin>=n) return mb_fail(m,ABI);
  flag=1u<<origin;
  if (len==4) {
    if ((unsigned)m->opened&flag) return mb_fail(m,CHECK);
    memcpy(m->c[origin],w,16);
    for (i=0;i<4;i++) m->coin_c[i]^=w[i];
    m->opened|=(int)flag;
  } else {
    if (len!=4+4*n || ((unsigned)m->opened&15u)!=(1u<<n)-1 ||
        ((unsigned)m->opened&(flag<<4)) || memcmp(w,m->c[origin],16)) return mb_fail(m,CHECK);
    m->opened|=(int)(flag<<4);
  }
  return 1;
}
