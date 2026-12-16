/* One-party garbling and evaluation. Wire numbers, file gate numbers
   and AND indices are distinct. Only scheduled projections leave here. */
#include "member.h"
#include <string.h>

typedef uint32_t Word;
typedef struct {
  Member *m;
  const MbProfile *pf;
  const MbCircuit *c;
  unsigned n,me,a,w,k;
  Word *wires,*table,*active;
  Word de[2][512*25],opened[2][16],pairs[4][8];
  MbSegment seg[64];
} Online;

static unsigned part(unsigned n,unsigned bound) { return n<bound?n:bound; }
static void put(Word *dst,const Word *src,unsigned n) {
  memcpy(dst,src,n*sizeof *dst);
}
static Word *wire(Online *o,unsigned i) { return o->wires+i*o->w; }
static Word *active(Online *o,unsigned i) { return o->active+i*(1+o->k); }
static Word *triple(Online *o,unsigned i) {
  return o->m->pool+(o->pf->u+o->pf->m+3*i)*o->a;
}
static unsigned bit(const Word *packed,unsigned i) {
  return (packed[i/32]>>(i%32))&1;
}
static int next_round(Member *m,unsigned stage,unsigned slot) {
  if (m->res.why || !mb_time(m,ROUND,NULL)) return 0;
  m->res.stage=stage; m->res.slot=slot; m->res.peer=MB_NONE;
  return mb_deadline(m);
}
static int next(Online *o,unsigned stage,unsigned slot) {
  return next_round(o->m,stage,slot);
}
static int direct(Online *o,const char *name,unsigned in,unsigned out) {
  return mb_call(o->m,MB_ON,name,in,out);
}
static int send_all(Online *o,unsigned slot,unsigned chunk,unsigned rows,
                    unsigned words,const Word *src) {
  MbRound r={o->m->res.stage,slot,0,chunk,rows,words};
  return mb_broadcast(o->m,&r,src);
}
static int routed(Online *o,const char *name,unsigned len,unsigned slot,
                  unsigned chunk,unsigned rows,unsigned words) {
  return direct(o,name,len,4+words) &&
         mb_segments(o->m,slot,0,rows,o->m->buf->out,4+words,o->seg) &&
         send_all(o,slot,chunk,rows,words,o->seg[0].data);
}
static void header(Online *o,unsigned count) {
  Word *a=o->m->buf->in;
  a[0]=o->n; a[1]=o->me; a[2]=count;
}
static int keys(Online *o,unsigned padded) {
  const MbProfile *p=o->pf;
  MbBuffer *b=o->m->buf;
  for (unsigned off=0;off<padded;off+=4096) {
    unsigned n=part(padded-off,4096);
    if (!next(o,10,MB_NONE)) return 0;
    header(o,off); b->in[3]=n;
    if (!direct(o,"wkGbKeys",4,4*n)) return 0;
    for (unsigned i=0;i<n && off+i<p->u+p->m;i++) {
      unsigned j=off+i;
      Word *w=wire(o,j<p->u?j:p->u+o->c->and_gate[j-p->u]);
      put(w,o->m->pool+j*o->a,o->a);
      put(w+o->a,b->out+4*i,4);
      if (w[0]>1) return mb_fail(o->m,ABI);
    }
  }
  return 1;
}
static int linear(Online *o,unsigned off,unsigned n) {
  MbBuffer *b=o->m->buf;
  unsigned pos=3;
  if (!next(o,10,MB_NONE)) return 0;
  header(o,n);
  for (unsigned i=0;i<n;i++) {
    const MbGate *g=o->c->gate+o->c->linear[off+i];
    b->in[pos++]=g->op;
    put(b->in+pos,wire(o,g->a),o->w); pos+=o->w;
    if (g->op==1) memset(b->in+pos,0,4*o->w);
    else put(b->in+pos,wire(o,g->b),o->w);
    pos+=o->w;
  }
  if (!direct(o,"wkGbLin",pos,n*o->w)) return 0;
  for (unsigned i=0;i<n;i++) {
    if (b->out[i*o->w]>1) return mb_fail(o->m,ABI);
    put(wire(o,o->pf->u+o->c->linear[off+i]),b->out+i*o->w,o->w);
  }
  return 1;
}

static int multiply(Online *o,unsigned off,unsigned n) {
  Member *m=o->m;
  Word *a=m->buf->in,*out=m->buf->out;
  unsigned r=o->a,pos=3;
  const Word *indices=o->c->and_gate+off;
  if (!next(o,10,MB_NONE)) return 0;
  header(o,n);
  for (unsigned i=0;i<n;i++) {
    const MbGate *g=o->c->gate+indices[i];
    Word *t=triple(o,off+i);
    put(a+pos,wire(o,g->a),r); pos+=r;
    put(a+pos,t,r); pos+=r;
    put(a+pos,wire(o,g->b),r); pos+=r;
    put(a+pos,t+r,r); pos+=r;
  }
  if (!direct(o,"wkGbMulDE",pos,2*r*n)) return 0;
  for (unsigned i=0;i<n;i++) for (unsigned j=0;j<2;j++) {
    Word *src=out+(2*i+j)*r;
    if (src[0]>1) return mb_fail(m,ABI);
    put(o->de[j]+i*r,src,r);
  }
  for (unsigned j=0;j<2;j++)
    if (!next(o,10,OB) || !mb_open_rows(m,o->de[j],n,o->opened[j],off,j)) return 0;
  if (!next(o,10,MB_NONE)) return 0;
  header(o,n); pos=3;
  for (unsigned i=0;i<n;i++) {
    a[pos++]=bit(o->opened[0],i); a[pos++]=bit(o->opened[1],i);
    put(a+pos,triple(o,off+i),3*r); pos+=3*r;
    put(a+pos,wire(o,o->pf->u+indices[i]),r); pos+=r;
  }
  if (!direct(o,"wkGbMulZ",pos,n*r) || !next(o,10,MB_NONE)) return 0;
  header(o,n); pos=3;
  for (unsigned i=0;i<n;i++) {
    const MbGate *g=o->c->gate+indices[i];
    Word *x=wire(o,g->a),*y=wire(o,g->b),*z=wire(o,o->pf->u+indices[i]);
    if (out[i*r]>1) return mb_fail(m,ABI);
    a[pos++]=indices[i];
    put(a+pos,x+r,4); put(a+pos+4,y+r,4); put(a+pos+8,z+r,4); pos+=12;
    put(a+pos,x,r); put(a+pos+r,y,r); put(a+pos+2*r,out+i*r,r); pos+=3*r;
  }
  if (!direct(o,"wkGbRows",pos,16*n*o->n)) return 0;
  put(o->table+16*off*o->n,out,16*n*o->n);
  return 1;
}

static int pairs(Online *o) {
  MbTransfer t[4]={0};
  Member *m=o->m;
  unsigned p=o->me,len=1+11*(o->n-p-1);
  if (!next(o,11,ZS)) return 0;
  header(o,0);
  if (!direct(o,"wkGbZs",2,len) ||
      !mb_segments(m,ZS,0,1,m->buf->out,len,o->seg)) return 0;
  for (unsigned q=0;q<o->n;q++) {
    MbLink *l=m->link+q;
    if (q>p) {
      put(o->pairs[q],o->seg[q-p-1].data,8);
      t[q].send=(MbFrame){POINT,p,q,p,11,l->sent,ZS,0,0,8};
      t[q].out=o->pairs[q];
    } else if (q<p) {
      t[q].recv=(MbFrame){POINT,q,p,q,11,l->received,ZS,0,0,8};
      t[q].in=o->pairs[q];
    }
  }
  return mb_pump(m,t);
}

static int tables(Online *o) {
  Member *m=o->m;
  Word *a=m->buf->in;
  unsigned blocks=o->n*o->pf->m,n;
  if (!pairs(o)) return 0;
  for (unsigned off=0;off<blocks;off+=n) {
    unsigned words,pos=4;
    n=part(blocks-off,o->n==4?512:1024); words=16*n;
    if (2+words*o->n>MB_MAX) return mb_fail(m,ABI);
    if (!next(o,12,GS)) return 0;
    header(o,off); a[3]=n;
    for (unsigned q=0;q<o->n;q++) if (q!=o->me) {
      put(a+pos,o->pairs[q],8); pos+=8;
    }
    put(a+pos,o->table+16*off,words);
    if (!routed(o,"wkGbMask",pos+words,GS,off,n,words) || !next(o,12,GC)) return 0;
    a[0]=o->n; a[1]=words;
    for (unsigned q=0;q<o->n;q++) put(a+2+q*words,m->cast->origin[q],words);
    if (!routed(o,"wkGbJoin",2+o->n*words,GC,off,n,words)) return 0;
    /* Only replace the raw blocks whose agreement just completed. */
    put(o->table+16*off,o->seg[0].data,words);
  }
  return 1;
}

static int inputs(Online *o) {
  Member *m=o->m;
  const MbProfile *p=o->pf;
  Word *a=m->buf->in;
  unsigned priv=2*p->a,n=p->u-priv,pos;
  if (!next(o,13,INPUT)) return 0;
  for (unsigned i=0;i<priv;i++)
    a[i]=wire(o,i)[0]^(Word)((m->shares[i/p->a]>>(i%p->a))&1);
  if (!send_all(o,INPUT,0,priv,priv,a)) return 0;
  for (unsigned i=0;i<priv;i++) {
    Word *v=active(o,i);
    *v=0;
    for (unsigned q=0;q<o->n;q++) *v^=m->cast->origin[q][i];
  }
  if (!next(o,13,OB) ||
      !mb_open_rows(m,m->pool+priv*o->a,n,o->opened[0],0,0)) return 0;
  pos=0;
  for (unsigned field=0;field<4;field++) {
    unsigned width=field<3?p->h:p->a;
    for (unsigned j=0;j<width;j++,pos++)
      *active(o,priv+pos)=bit(o->opened[0],pos)^bit(m->pub+20+field,j);
  }
  if (pos!=n) return mb_fail(m,ABI);
  if (!next(o,13,ON)) return 0;
  header(o,p->u); pos=3;
  for (unsigned i=0;i<p->u;i++) {
    a[pos++]=*active(o,i);
    put(a+pos,wire(o,i)+o->a,4); pos+=4;
  }
  if (!routed(o,"wkOnIn",pos,ON,0,p->u,4*p->u)) return 0;
  for (unsigned i=0;i<p->u;i++) for (unsigned q=0;q<o->n;q++)
    put(active(o,i)+1+4*q,m->cast->origin[q]+4*i,4);
  return 1;
}

static int evaluate(Online *o,unsigned off,unsigned n) {
  Member *m=o->m;
  Word *a=m->buf->in;
  unsigned pos=3,k=o->k,ands=0,in,out;
  if (!next(o,14,MB_NONE)) return 0;
  for (unsigned i=0;i<n;i++) ands+=o->c->gate[o->c->order[off+i]].op==2;
  if (!mb_eval_size(o->n,n,ands,&in,&out)) return mb_fail(m,ABI);
  header(o,n);
  for (unsigned i=0;i<n;i++) {
    unsigned file=o->c->order[off+i];
    const MbGate *g=o->c->gate+file;
    Word *x=active(o,g->a),*y=active(o,g->b);
    a[pos++]=g->op; a[pos++]=file;
    a[pos++]=x[0]; a[pos++]=g->op==1?0:y[0];
    put(a+pos,x+1,k); pos+=k;
    if (g->op==1) memset(a+pos,0,4*k);
    else put(a+pos,y+1,k);
    pos+=k;
    if (g->op==2) {
      put(a+pos,o->table+16*o->n*(g->base-o->pf->u),16*o->n);
      pos+=16*o->n;
      put(a+pos,wire(o,o->pf->u+file)+o->a,4); pos+=4;
    }
  }
  if (pos!=in) return mb_fail(m,ABI);
  if (!direct(o,"wkOnEval",pos,out)) return 0;
  for (unsigned i=0;i<n;i++)
    put(active(o,o->pf->u+o->c->order[off+i]),m->buf->out+i*(1+k),1+k);
  return 1;
}
static int levels(Online *o,int all) {
  const Word *offset=all?o->c->es:o->c->ls;
  unsigned end=all?o->pf->levels:o->pf->linear;
  for (unsigned i=1;i<=end;i++)
    for (unsigned j=offset[i];j<offset[i+1];j+=512) {
      unsigned count=part(offset[i+1]-j,512);
      if (!(all?evaluate(o,j,count):linear(o,j,count))) return 0;
    }
  return 1;
}
static int output(Online *o) {
  Member *m=o->m;
  unsigned last=o->pf->w-1;
  if (!next(o,14,OB) || !mb_open_rows(m,wire(o,last),1,o->opened[0],0,0)) return 0;
  mb_release_vm(m->vm+MB_WRK);
  if (!next(o,14,RESULT)) return 0;
  m->buf->in[0]=bit(o->opened[0],0);
  m->buf->in[1]=*active(o,last);
  if (!direct(o,"wkOnOut",2,1) || !send_all(o,RESULT,0,1,1,m->buf->out)) return 0;
  m->res.bit=m->buf->out[0];
  return 1;
}
static int announce(Member *m,const Word *value,unsigned words) {
  MbRound r={m->res.stage,m->res.slot,0,0,1,words};
  return mb_broadcast(m,&r,value);
}
static int sign_result(Member *m) {
  MbSegment seg[64];
  Word done[4]={m->res.bit,1,0,NA};
  if (!next_round(m,15,PK) || !mb_call(m,MB_ON,"wkAttKey",0,16) ||
      !announce(m,m->buf->out,16) ||
      !next_round(m,15,ATT) || !mb_sign_input(m,m->res.bit) ||
      !mb_call(m,MB_ON,"wkAttSign",51,28) ||
      !mb_segments(m,ATT,0,1,m->buf->out,28,seg) ||
      !announce(m,seg[0].data,24)) return 0;
  m->res.outcome=NA;
  if (m->pub[59]) {
    if (!next_round(m,16,FILL) || !mb_call(m,MB_FILL,"wkFillCert",0,24) ||
        !announce(m,m->buf->out,24) ||
        !next_round(m,16,MB_NONE) || !mb_settle(m,m->res.bit)) return 0;
    done[2]=1;
    done[3]=m->res.outcome;
  }
  return next_round(m,17,DONE) && announce(m,done,4) &&
         mb_terminal(m) && mb_confirm(m,done);
}
static int online(Online *o,unsigned padded) {
  const MbProfile *p=o->pf;
  size_t len;
  const unsigned char *ref=mb_reference(MB_WRK,&len);
  /* Preprocessing released the first instance. The admitted image
     was compared byte for byte to this immutable resource. */
  if (!mb_load(o->m,MB_WRK,ref,len) || !keys(o,padded) || !levels(o,0)) return 0;
  for (unsigned i=0;i<p->m;i+=512)
    if (!multiply(o,i,part(p->m-i,512))) return 0;
  return tables(o) && inputs(o) && levels(o,1) && output(o);
}

static int evaluate_pool(Member *m,const MbProfile *p,MbCounts counts) {
  Online *o;
  size_t wires,table,keys_bytes;
  int ok;
  if (!next_round(m,10,MB_NONE)) return 0;
  o=mb_alloc(m,sizeof *o);
  if (!o) return 0;
  o->m=m; o->c=m->circuit; o->pf=p;
  o->n=m->args.n; o->me=m->args.me;
  o->a=counts.arec; o->w=counts.wrec; o->k=4*o->n;
  /* Closed profiles: <=73823 wires, 24676 ANDs, 29 words per wire. */
  wires=(size_t)p->w*o->w*sizeof(Word);
  table=(size_t)16*p->m*o->n*sizeof(Word);
  keys_bytes=(size_t)p->w*(1+o->k)*sizeof(Word);
  o->wires=mb_alloc(m,wires);
  if (o->wires) o->table=mb_alloc(m,table);
  if (o->table) o->active=mb_alloc(m,keys_bytes);
  ok=o->active && online(o,counts.v);
  mb_release(m,o->active,keys_bytes);
  mb_release(m,o->table,table);
  mb_release(m,o->wires,wires);
  mb_release(m,o,sizeof *o);
  return ok && mb_time(m,ROUND,NULL);
}

static void clear_buffers(Member *m) {
  mb_wipe(m->buf,sizeof *m->buf);
  if (m->cast) mb_wipe(m->cast,sizeof *m->cast);
}
int mb_finish(Member *m) {
  const MbProfile *p;
  MbCounts counts;
  int ok;
  if (m->res.why || !m->pool || !m->seeded || !m->buf || !m->circuit ||
      m->pub[59]!=(unsigned)(m->args.module[MB_FILL]!=NULL) || m->args.verify || m->ready ||
      m->committed || m->collected || m->agreed || m->drained || m->revealed!=7 ||
      !mb_counts(m->args.n,m->args.pf,&counts) || m->args.me>=m->args.n ||
      m->opened!=(int)(17*((1u<<m->args.n)-1))) return mb_fail(m,ABI);
  p=mb_profiles+m->args.pf;
  if (m->pool_words!=(p->u+4*p->m)*counts.arec) return mb_fail(m,ABI);
  ok=evaluate_pool(m,p,counts);
  /* Consume the pool exactly once. Signing needs only the public
     result and context, the seed and the remaining guest modules. */
  mb_release(m,m->pool,m->pool_words*sizeof *m->pool);
  m->pool=NULL;
  m->pool_words=0;
  mb_wipe(m->shares,sizeof m->shares);
  clear_buffers(m);
  if (ok) ok=sign_result(m);
  mb_wipe(m->seed,sizeof m->seed);
  clear_buffers(m);
  return ok && mb_time(m,ROUND,NULL);
}
