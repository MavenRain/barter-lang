/* Execute only checked module images. The fixed scalar settlement entry
   is deliberately separate from the seeded, counted-buffer ABI. */
#include "member.h"
#include <string.h>

/* The C string terminator is outside the compared module image. */
extern const unsigned char mb_wrk[12765464+1],mb_on[4318848+1],mb_fill[357883+1];
const unsigned char *mb_reference(unsigned id,size_t *n) {
  if (id==MB_WRK) { *n=sizeof mb_wrk-1; return mb_wrk; }
  if (id==MB_ON) { *n=sizeof mb_on-1; return mb_on; }
  if (id==MB_FILL) { *n=sizeof mb_fill-1; return mb_fill; }
  *n=0;
  return NULL;
}
static const char *const names[]={
  "wkEchoT1","wkStepProbeT1","wkConsT1","wkHashT1","wkStreamT1","wkTransposeT1","wkGfMulT1",
  "wkBotRecv1","wkBotSend","wkBotRecv2","wkCotInit","wkTnRand","wkCotR1","wkCotS1",
  "wkCotR2","wkCotS2","wkTnCommit","wkTnOpen","wkTnCoins","wkTnOpenOut","wkTnOpenChk",
  "wkTnBitAcc","wkTnBitZ","wkTnBitChk","wkTriD","wkTriW","wkTriZ","wkBkDE","wkBkF","wkBkComb",
  "wkGbKeys","wkGbLin","wkGbMulDE","wkGbMulZ","wkGbRows","wkGbZs","wkGbMask","wkGbJoin",
  "wkOnIn","wkOnEval","wkOnOut","wkCdStep","wkAttKey","wkAttSign","settleT4","wkFillCert"
};
static int entry(WasmModule *mod,const char *name,uint32_t *index) {
  uint32_t in,out;
  return wasm_find_export_func(mod,name,index,&in,&out) && !in && out==1;
}
static int shape(WasmModule *mod,unsigned id) {
  const unsigned start[]={0,30,45,46},pages[]={3459,5153,65},funcs[]={64,95,18};
  WasmInfo info;
  uint32_t i,idx;
  wasm_module_info(mod,&info);
  if (!info.has_memory || !info.memory_exported || info.mem_pages!=pages[id] ||
      info.global_count!=1 || info.func_count!=funcs[id] ||
      info.export_count!=1+start[id+1]-start[id]) return 0;
  for (i=start[id];i<start[id+1];i++) if (!entry(mod,names[i],&idx)) return 0;
  return 1;
}
void mb_release_vm(MbVM *vm) {
  wasm_instance_dispose(vm->instance);
  if (vm->module) wasm_module_free(vm->module);
  vm->instance=NULL; vm->module=NULL;
}
int mb_load(Member *m,unsigned id,const unsigned char *data,size_t len) {
  WasmModule *mod=NULL;
  size_t n,i;
  const unsigned char *ref=mb_reference(id,&n);
  WasmErr e;
  if (!ref || !data || len!=n || m->vm[id].module) return mb_fail(m,MODULE);
  for (i=0;i<len;i+=65536) {
    if (!mb_time(m,ROUND,NULL)) return 0;
    if (memcmp(ref+i,data+i,len-i<65536?len-i:65536)) return mb_fail(m,MODULE);
  }
  e=wasm_module_load(data,len,&mod,NULL,0);
  if (e==WASM_OK) e=wasm_module_validate_all(mod,NULL,NULL,0);
  if (e!=WASM_OK || !shape(mod,id)) {
    if (mod) wasm_module_free(mod);
    return mb_fail(m,e==WASM_ERR_OOM?MEMORY:MODULE);
  }
  m->vm[id].module=mod;
  if (!m->buf) m->buf=mb_alloc(m,sizeof *m->buf);
  return m->buf && mb_time(m,ROUND,NULL);
}
int mb_open_vm(Member *m,unsigned id) {
  unsigned char *b;
  size_t n;
  int ok;
  if (id>MB_FILL || !m->args.module[id]) return mb_fail(m,MODULE);
  if (!mb_file(m,m->args.module[id],MB_MODULE,&b,&n)) return 0;
  ok=mb_load(m,id,b,n);
  mb_release(m,b,n);
  return ok;
}
static int start(Member *m,unsigned id,const char *name,uint32_t *idx) {
  MbVM *vm;
  if (id>MB_FILL || !name || !m->buf) return mb_fail(m,MODULE);
  vm=m->vm+id;
  if (!vm->module || !entry(vm->module,name,idx)) return mb_fail(m,MODULE);
  if (!mb_time(m,ROUND,NULL)) return 0;
  if (!vm->instance) {
    WasmErr err;
    if ((id==MB_FILL && m->vm[MB_WRK].instance) || (id==MB_WRK && m->vm[MB_FILL].instance))
      return mb_fail(m,MEMORY);
    err=wasm_instance_new(vm->module,&vm->instance);
    if (err!=WASM_OK) return mb_fail(m,err==WASM_ERR_OOM?MEMORY:MODULE);
  }
  wasm_mem_zero(vm->instance);
  return mb_time(m,ROUND,NULL);
}
static int cancelled(void *context) {
  Member *m=context;
  return mb_time(m,ROUND,NULL)?0:mb_code(m->res.why);
}
static int run(Member *m,WasmInstance *v,uint32_t idx,uint64_t *st,uint64_t *out) {
  WasmStats stats={0};
  WasmErr e;
  int cancel=0;
  if (!mb_time(m,ROUND,NULL)) return 0;
  e=m->io->invoke(m->io->ctx,v,idx,m->args.limit,st,&stats,cancelled,m,&cancel);
  if (cancel || !mb_time(m,ROUND,NULL)) return mb_fail(m,SYSTEM);
  if (!mb_add(m,&m->res.calls,1) || !mb_add(m,&m->res.steps,stats.steps)) return 0;
  if (e!=WASM_OK) {
    if (e==WASM_TRAP_STEP_LIMIT) return mb_fail(m,LIMIT);
    if (e==WASM_ERR_OOM) return mb_fail(m,MEMORY);
    return mb_fail(m,wasm_err_is_trap(e)?TRAP:MODULE);
  }
  if (wasm_mem_read_u64s(v,0,out,1)!=WASM_OK || *out>UINT32_MAX) return mb_fail(m,ABI);
  return 1;
}
static int reject(Member *m,uint64_t tag) {
  if (tag>=10) return mb_fail(m,ABI);
  if (!m->res.why) m->res.tag=(uint32_t)tag;
  return mb_fail(m,REJECT);
}
static int write_words(Member *m,WasmInstance *vm,size_t off,const uint32_t *w,size_t n) {
  uint64_t *tmp=m->buf->wide;
  while (n) {
    size_t i,k=n<2048?n:2048;
    WasmErr err;
    if (!mb_time(m,ROUND,NULL)) return 0;
    for (i=0;i<k;i++) tmp[i]=w[i];
    err=wasm_mem_write_u64s(vm,off,tmp,k);
    mb_wipe(tmp,k*sizeof *tmp);
    if (err!=WASM_OK) return mb_fail(m,ABI);
    off+=8*k; w+=k; n-=k;
  }
  return 1;
}
static int wide_call(Member *m,unsigned id,const char *name,size_t count,size_t expected) {
  WasmInstance *v;
  uint32_t idx;
  uint64_t st=0,out=0,n=count;
  size_t i;
  MbBuffer *b=m->buf;
  if (!m->seeded || count>MB_MAX || expected>MB_MAX || !name || !strcmp(name,"settleT4"))
    return mb_fail(m,ABI);
  /* The first seven WRK exports are probes with different slot layouts.
     They are required by the module pin but cannot use the seeded ABI. */
  if (id==MB_WRK)
    for (i=0;i<7;i++) if (!strcmp(name,names[i])) return mb_fail(m,ABI);
  if (!start(m,id,name,&idx)) return 0;
  v=m->vm[id].instance;
  if (!write_words(m,v,192,m->seed,8) || wasm_mem_write_u64s(v,256,&n,1)!=WASM_OK ||
      !write_words(m,v,264,b->in,count)) return mb_fail(m,ABI);
  if (!run(m,v,idx,&st,&out)) return 0;
  if (st==2) return reject(m,out);
  if (st || out!=expected || wasm_mem_read_u64s(v,524552,&n,1)!=WASM_OK || n!=out)
    return mb_fail(m,ABI);
  for (i=0;i<expected;i+=2048) {
    size_t j,k=expected-i<2048?expected-i:2048;
    if (!mb_time(m,ROUND,NULL)) return 0;
    if (wasm_mem_read_u64s(v,524560+8*i,b->wide,k)!=WASM_OK) return mb_fail(m,ABI);
    for (j=0;j<k;j++) {
      if (b->wide[j]>UINT32_MAX) return mb_fail(m,ABI);
      b->out[i+j]=(uint32_t)b->wide[j];
    }
    mb_wipe(b->wide,k*8);
  }
  if (id==MB_ON && !strcmp(name,"wkOnOut")) {
    if (count!=2 || expected!=1 || b->out[0]>1) return mb_fail(m,ABI);
  }
  if (id==MB_ON && !strcmp(name,"wkOnEval")) {
    unsigned n=m->args.n;
    size_t stride;
    if (count<3 || n<2 || n>4 || b->in[0]!=n || b->in[1]!=m->args.me ||
        !b->in[2] || b->in[2]>512) return mb_fail(m,ABI);
    stride=1+4*n;
    if (expected!=b->in[2]*stride) return mb_fail(m,ABI);
    for (i=0;i<expected;i+=stride)
      if (b->out[i]>1) return mb_fail(m,ABI);
  }
  return mb_time(m,ROUND,NULL);
}
int mb_call(Member *m,unsigned id,const char *name,size_t count,size_t expected) {
  int ok=wide_call(m,id,name,count,expected);
  if (m->buf) {
    mb_wipe(m->buf->in,sizeof m->buf->in);
    mb_wipe(m->buf->wide,sizeof m->buf->wide);
    if (!ok) mb_wipe(m->buf->out,sizeof m->buf->out);
  }
  return ok;
}

int mb_sign_input(Member *m,unsigned bit) {
  uint32_t *b;
  if (m->res.why!=OK) return 0;
  if (!m->buf || bit>1) return mb_fail(m,ABI);
  b=m->buf->in;
  memcpy(b,m->pub+25,32); memcpy(b+8,m->pub+12,32);
  memcpy(b+16,m->pub+20,20); memset(b+21,0,12); b[24]=bit;
  memcpy(b+25,m->pub+33,32); memcpy(b+33,m->pub+41,64);
  b[49]=bit?m->pub[57]:0; b[50]=bit?m->pub[58]:0;
  return 1;
}
int mb_verdict(Member *m,uint64_t st,uint64_t value,unsigned bit) {
  if (m->res.why!=OK) return 0;
  if (bit>1) return mb_fail(m,ABI);
  if (st==2 && value==5 && !bit) m->res.outcome=BELOW;
  else if (st==2) return reject(m,value);
  else if (st || !bit || value>1) return mb_fail(m,ABI);
  else m->res.outcome=value?FILLED:UNFILLED;
  m->res.bit=bit;
  return 1;
}

#include "member_data.h"
int mb_context_matches(const uint32_t *p) {
  const uint32_t vector[5]={2,1,2,4,0};
  return p[59]==1 && (p[3]==1 || p[3]==2) && p[57]==3 && !p[58] &&
         !memcmp(p+20,vector,sizeof vector) && !memcmp(p+25,T4_STMT,32) &&
         !memcmp(p+33,T4_RID,32) && !memcmp(p+41,T4_FIX_S6+1,64);
}
int mb_unique(const MbRow *r,unsigned n) {
  unsigned i,j;
  if (n<2 || n>4) return 0;
  for (i=0;i<n;i++) for (j=0;j<i;j++) if (!memcmp(r[i].key,r[j].key,64)) return 0;
  return 1;
}

/* Monotonically increasing byte ranges. The fixed ABI has 29896 slots
   beginning at 192. No record value supplies an offset or a length. */
static int span(Member *m,size_t *end,size_t off,const uint32_t *words,size_t n) {
  const size_t bound=192+8*29896;
  if (off<*end || off%8 || off>bound || n>(bound-off)/8) return mb_fail(m,ABI);
  *end=off+n*8;
  return write_words(m,m->vm[MB_ON].instance,off,words,n);
}
static int rows(Member *m,size_t *end,size_t off,unsigned type,unsigned bit) {
  uint32_t prefix[3]={m->args.pf,bit,m->args.n};
  unsigned i;
  if (!span(m,end,off,prefix+(type==2?0:2),type==2?3:1)) return 0;
  for (i=0;i<m->args.n;i++) {
    const MbRow *row=m->rows+i;
    if (!span(m,end,*end,row->key,16)) return 0;
    if (type && !span(m,end,*end,type==1?row->fill:row->att,24)) return 0;
  }
  return 1;
}
int mb_settle(Member *m,unsigned bit) {
  uint32_t index;
  unsigned i;
  uint64_t status=0,word=0;
  size_t end=192;
  if (m->res.why) return 0;
  m->checked=0;
  if (!mb_context_matches(m->pub) || m->args.pf!=m->pub[3] || m->args.n!=m->pub[2] ||
      !mb_unique(m->rows,m->args.n) || bit>1) return mb_fail(m,PUBLIC);
  if (!start(m,MB_ON,"settleT4",&index) || !rows(m,&end,192,0,bit)) return 0;
  for (i=0;i<10;i++) {
    const T4FixSpan *s=T4_FIX_SPANS+i;
    if (i==7 && !rows(m,&end,183232,1,bit)) return 0;
    if (!span(m,&end,s->off,s->words,s->count)) return 0;
  }
  if (!rows(m,&end,234216,2,bit) ||
      !run(m,m->vm[MB_ON].instance,index,&status,&word) ||
      !mb_verdict(m,status,word,bit)) return 0;
  if (m->res.outcome!=(bit?FILLED:BELOW)) return mb_fail(m,m->args.verify?PUBLIC:ABI);
  memcpy(m->verified_pub,m->pub,sizeof m->pub);
  memcpy(m->verified_rows,m->rows,sizeof m->rows);
  m->verified_bit=bit;
  m->checked=1;
  return 1;
}
int mb_verified(const Member *m) {
  return m->res.why==OK && m->checked &&
         m->args.n==m->pub[2] && m->args.pf==m->pub[3] &&
         m->res.n==m->args.n && m->res.pf==m->args.pf &&
         m->res.bit==m->verified_bit && m->res.bit<=1 &&
         m->res.outcome==(m->res.bit?FILLED:BELOW) &&
         !memcmp(m->pub,m->verified_pub,sizeof m->pub) &&
         !memcmp(m->rows,m->verified_rows,sizeof m->rows);
}
