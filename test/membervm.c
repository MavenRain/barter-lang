/* Unit-only translation unit. Observe the instant of free, including unused
   storage, without an observer, a test switch or a second VM loop in the host. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static struct { void *ptr; size_t n; } live[5];
static int watching, requested, fail_at, freed, dirty;

static void *watch_alloc(size_t n, int zero) {
  void *p;
  int i = 0;
  if (watching && (++requested == fail_at || requested > 5)) return NULL;
  p = zero ? calloc(1, n) : malloc(n);
  if (watching && p) {
    while (i < 5 && live[i].ptr) i++;
    if (i == 5) abort();
    live[i].ptr = p;
    live[i].n = n;
  }
  return p;
}
static void watch_free(void *p) {
  int i;
  if (watching && p) {
    for (i = 0; i < 5 && p != live[i].ptr; i++) {}
    if (i == 5) abort();
    if (!fail_at) {
      const volatile unsigned char *s = p;
      size_t j;
      for (j = 0; j < live[i].n; j++) if (s[j]) { dirty++; break; }
    }
    live[i].ptr = NULL;
    freed++;
  }
  free(p);
}
#define malloc(n) watch_alloc(n,0)
#define calloc(n,z) watch_alloc((n)*(z),1)
#define free(p) watch_free(p)
#include "barterd/wasm_interp.c"
#undef free
#undef calloc
#undef malloc

/* Four zero-argument functions. Call a constant via a nested frame, loop,
   and divide by zero. All functions have a single i64 result. */
static const unsigned char tiny[] = {
  0,97,115,109,1,0,0,0, 1,5,1,96,0,1,126, 3,5,4,0,0,0,0,
  5,4,1,1,1,1, 6,6,1,126,1,66,0,11,
  7,5,1,1,'f',0,0,
  10,29,4,
  4,0,16,1,11,
  4,0,66,7,11,
  9,0,3,64,12,0,11,66,0,11,
  7,0,66,1,66,0,128,11
};
static int tick(void *v) {
  int *x = v;
  return ++x[0] == x[1] ? x[2] : 0;
}
static void stain(WasmInstance *i) {
  memset(i->mem,0xa5,i->mem_bytes);
  memset(i->globals,0xa5,sizeof i->globals);
  memset(i->frames,0xa5,sizeof *i->frames * WASM_CALL_DEPTH_MAX);
  memset(i->vstack,0xa5,sizeof *i->vstack * WASM_VSTACK_CAP);
  memset(i->lstack,0xa5,sizeof *i->lstack * WASM_LSTACK_CAP);
}

#define VM(name, assertion) do { if (!(assertion)) return name; } while (0)
const char *member_vm_case(void) {
  WasmModule *m = NULL;
  WasmInstance *i = NULL;
  char msg[128];
  int x[3] = {0,0,0}, stop, k;
  uint64_t ret;
  WasmStats old = {0}, guarded = {0};
  VM("fixture", wasm_module_load(tiny,sizeof tiny,&m,msg,sizeof msg)==WASM_OK &&
                wasm_module_validate_all(m,NULL,msg,sizeof msg)==WASM_OK);
  watching = 1;
  for (k=1;k<=5;k++) {
    requested = freed = 0;
    fail_at = k;
    VM("partial constructor",wasm_instance_new(m,&i)==WASM_ERR_OOM && !i &&
                             freed==requested-1);
  }
  fail_at = 0;
  for (k=0;k<5;k++) {
    requested = freed = dirty = 0;
    VM("five allocations",wasm_instance_new(m,&i)==WASM_OK && requested==5);
    stain(i);
    ret=99;
    stop=0;
    x[0]=0;
    x[1]=k==0 ? 0 : k;
    x[2]=k==3 ? 5 : 130;
    if (!k) {
      VM("legacy",wasm_call(i,0,NULL,0,128,&ret,&old,msg,sizeof msg)==WASM_OK &&
         ret==7 && old.max_call_depth==2);
      ret=99;
      VM("same charges",wasm_call_cancel(i,0,NULL,0,128,&ret,&guarded,msg,sizeof msg,
         tick,x,&stop)==WASM_OK && !stop && x[0]==2 && ret==7 &&
         old.steps==guarded.steps && old.max_call_depth==guarded.max_call_depth &&
         old.max_lstack==guarded.max_lstack && old.max_vstack==guarded.max_vstack &&
         old.max_ctrl_depth==guarded.max_ctrl_depth);
    } else if (k<4) {
      VM("cancel",wasm_call_cancel(i,k==3?2:0,NULL,0,50000,&ret,&guarded,msg,sizeof msg,
         tick,x,&stop)==WASM_OK && stop==x[2] && ret==99);
      VM("cadence",guarded.steps==(k==1?0:k==2?old.steps:32768));
    } else {
      VM("step limit",wasm_call_cancel(i,2,NULL,0,16385,&ret,&guarded,msg,sizeof msg,
         tick,x,&stop)==WASM_TRAP_STEP_LIMIT && !stop && guarded.steps==16385 && x[0]==3);
      VM("legacy limit",wasm_call(i,2,NULL,0,16385,&ret,&old,msg,sizeof msg)==WASM_TRAP_STEP_LIMIT &&
         guarded.steps==old.steps && ret==99);
      VM("legacy trap",wasm_call(i,3,NULL,0,0,&ret,&old,msg,sizeof msg)==WASM_TRAP_DIV_ZERO);
      x[0]=x[1]=0;
      VM("trap",wasm_call_cancel(i,3,NULL,0,0,&ret,&guarded,msg,sizeof msg,tick,x,&stop)
         ==WASM_TRAP_DIV_ZERO && old.steps==guarded.steps && !stop && ret==99);
    }
    wasm_instance_dispose(i);
    VM("wipe all capacities",!dirty && freed==5);
  }
  watching=0;
  wasm_instance_dispose(NULL);
  wasm_module_free(m);
  return NULL;
}
#ifdef VM_ONLY
int main(void) {
  const char *err = member_vm_case();
  if (err) fprintf(stderr,"life/vm %s\n",err);
  return err != NULL;
}
#endif
