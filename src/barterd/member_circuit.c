/* Public circuit parsing, stable dependency levels and the guest digest. */
#include "member.h"
#include <string.h>

const MbProfile mb_profiles[3]={
  {1,1,6,29,35,15,9,3,12,
   {0xe9a50820,0xc17f5771,0xfef44517,0x102f3f6e,0xbb369362,0x337ebf69,0x0654dd02,0xccc7cab5},
   {0xf97cb472,0x026e8ef2,0x43717ef1,0xfaf34ca8,0x1ce39341,0x487dc295,0x6e717cb7,0x0c2dae30}},
  {4,3,21,425,446,159,6,10,31,
   {0x8c71aee4,0x3af49364,0xdba7d51d,0xda7f175f,0xab6c51e0,0x646eb3f2,0x6c6135cd,0xcc4e94bf},
   {0x3ee55a42,0xced7340a,0x9e0585e1,0xbf0ca7d4,0x8cdd026d,0x54436083,0xae4c0490,0x13067bb3}},
  {64,32,288,73535,73823,24676,4,128,356,
   {0x18830761,0x6a177b9e,0xb0ad2f89,0x06d9a56f,0xe8ed4236,0x133ab170,0x45e10c77,0x6d4a272f},
   {0xba33ec8b,0x9bae5273,0xfe34f0e9,0xf8372a7c,0xba090812,0x22ed9eee,0xcf7cd8de,0x2dd18ec5}}
};
typedef struct { const unsigned char *p,*end; } Text;
static int expect(Text *t,const char *s) {
  size_t n=strlen(s);
  if ((size_t)(t->end-t->p)<n || memcmp(t->p,s,n)) return 0;
  t->p+=n;
  return 1;
}
static int decimal(Text *t,uint32_t *out,int sep) {
  const unsigned char *first=t->p;
  uint32_t x=0;
  while (t->p!=t->end && *t->p>='0' && *t->p<='9') {
    unsigned d=*t->p++-'0';
    if (x>(UINT32_MAX-d)/10) return 0;
    x=x*10+d;
  }
  if (first==t->p || (*first=='0' && t->p-first>1) || t->p==t->end || *t->p++!=sep) return 0;
  *out=x;
  return 1;
}
static int header(Text *t,const MbProfile *p) {
  uint32_t fields[]={p->g,p->w,6,p->a,p->a,p->h,p->h,p->h,p->a},x;
  unsigned i;
  for (i=0;i<9;i++)
    if (!decimal(t,&x,i==1 || i==8?'\n':' ') || x!=fields[i]) return 0;
  return expect(t,"1 1\n\n");
}
static int gate(Text *t,MbGate *g,unsigned wire) {
  uint32_t arity,out;
  if (!decimal(t,&arity,' ') || (arity!=1 && arity!=2) || !expect(t,"1 ") ||
      !decimal(t,&g->a,' ') || (arity==2 && !decimal(t,&g->b,' ')) ||
      !decimal(t,&out,' ') || g->a>=wire || g->b>=wire || out!=wire) return 0;
  if (arity==1) { g->op=1; return expect(t,"INV\n"); }
  if (expect(t,"AND\n")) { g->op=2; return 1; }
  g->op=0;
  return expect(t,"XOR\n");
}
static unsigned depth(const MbCircuit *c,unsigned inputs,unsigned wire,int linear) {
  const MbGate *g;
  if (wire<inputs) return 0;
  g=c->gate+(wire-inputs);
  return linear?g->lin:g->level;
}
static unsigned next(const MbCircuit *c,unsigned u,const MbGate *g,int linear) {
  unsigned a=depth(c,u,g->a,linear),b=depth(c,u,g->b,linear);
  return 1+(a>b?a:b);
}
int mb_circuit(Member *m,const unsigned char *b,size_t len) {
  const MbProfile *p;
  MbCircuit *c;
  Text t;
  uint32_t lc[358]={0},ec[358]={0};
  unsigned i,k=0;
  if (m->res.why!=OK) return 0;
  if (m->args.pf>2 || !len || len>MB_CIRCUIT || m->circuit) return mb_fail(m,CIRCUIT);
  p=mb_profiles+m->args.pf;
  t.p=b; t.end=b+len;
  if (!header(&t,p)) return mb_fail(m,CIRCUIT);
  m->circuit=c=mb_alloc(m,sizeof *c);
  if (!c) return 0;
  for (i=0;i<p->g;i++) {
    MbGate *g=c->gate+i;
    if (!(i%512) && !mb_time(m,ROUND,NULL)) return 0;
    if (!gate(&t,g,p->u+i)) return mb_fail(m,CIRCUIT);
    g->level=next(c,p->u,g,0);
    if (g->level>p->levels) return mb_fail(m,CIRCUIT);
    ec[g->level]++;
    if (g->op==2) {
      if (k>=p->m) return mb_fail(m,CIRCUIT);
      g->base=p->u+k; c->and_gate[k++]=i;
    } else {
      g->base=MB_NONE; g->lin=next(c,p->u,g,1);
      if (g->lin>p->linear) return mb_fail(m,CIRCUIT);
      lc[g->lin]++;
    }
  }
  if (t.p!=t.end || k!=p->m || !ec[p->levels] || !lc[p->linear]) return mb_fail(m,CIRCUIT);
  for (i=1;i<=p->levels;i++) {
    c->es[i+1]=c->es[i]+ec[i]; c->ls[i+1]=c->ls[i]+lc[i];
    ec[i]=c->es[i]; lc[i]=c->ls[i];
  }
  for (i=0;i<p->g;i++) {
    const MbGate *g=c->gate+i;
    if (!(i%4096) && !mb_time(m,ROUND,NULL)) return 0;
    c->order[ec[g->level]++]=i;
    if (g->lin) c->linear[lc[g->lin]++]=i;
  }
  return 1;
}
int mb_digest(Member *m) {
  const MbProfile *p;
  const uint32_t *cd;
  unsigned i,j;
  if (!m->circuit || !m->buf || m->args.pf>2) return mb_fail(m,ABI);
  p=mb_profiles+m->args.pf;
  cd=p->initial;
  for (i=0;i<p->g;i+=8192) {
    unsigned n=p->g-i;
    uint32_t *w=m->buf->in;
    if (n>8192) n=8192;
    memcpy(w,cd,32);
    w[8]=(i==0)+2u*(i+n==p->g); w[9]=n;
    for (j=0;j<n;j++) {
      const MbGate *g=m->circuit->gate+i+j;
      if (g->op>2 || (g->op==1 && g->b)) return mb_fail(m,CIRCUIT);
      w[10+4*j]=g->op; w[11+4*j]=g->a; w[12+4*j]=g->b; w[13+4*j]=p->u+i+j;
    }
    if (!mb_call(m,MB_ON,"wkCdStep",10+4*n,8)) return 0;
    cd=m->buf->out;
  }
  if (memcmp(cd,p->digest,32) || memcmp(cd,m->pub+12,32)) return mb_fail(m,CIRCUIT);
  return 1;
}
