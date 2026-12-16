/* D-3 known-bit tests only. No live transport or private user inputs.
   Use white-box access solely for wiping test instances. */
#define _POSIX_C_SOURCE 200809L
#include <sys/resource.h>
#include <sys/random.h>
#include <sys/wait.h>
#include <signal.h>
#include <errno.h>
#include <unistd.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "barterd/wasm_interp.c"
#include "barterd/member_data.h"
#include "memberfill-old.h"

enum { N=3, WIDE=524552, NSLOTS=29896, MAXPK=16, SIGWORDS=24 };
typedef struct { uint32_t pk[MAXPK], fill[SIGWORDS], att[SIGWORDS]; } Public;
typedef struct { WasmModule *m; WasmInstance *i; } VM;
typedef struct { uint64_t code,value; WasmStats stats; } Result;
static const char *online, *certmod, *diag;
static int summary;
static const uint32_t cd[8]={0x3ee55a42u,0xced7340au,0x9e0585e1u,0xbf0ca7d4u,
    0x8cdd026du,0x54436083u,0xae4c0490u,0x13067bb3u};
static void erase(void *p,size_t n) {
    volatile unsigned char *v=p;
    while(n) v[--n]=0;
}
static void drop(VM *v) {
    WasmInstance *i=v->i;
    if(i) {
        erase(i->mem,i->mem_bytes);
        erase(i->globals,sizeof i->globals);
        erase(i->vstack,WASM_VSTACK_CAP*sizeof *i->vstack);
        erase(i->lstack,WASM_LSTACK_CAP*sizeof *i->lstack);
        erase(i->frames,WASM_CALL_DEPTH_MAX*sizeof *i->frames);
        wasm_instance_free(i);
    }
    if(v->m) wasm_module_free(v->m);
    *v=(VM){0};
}
static int load_vm(VM *v,const char *path) {
    FILE *f=fopen(path,"rb");
    unsigned char *data=NULL;
    char err[128]={0};
    long n;
    int ok=0;
    if(!f) { fprintf(stderr,"missing test module %s\n",path); return 0; }
    if(!fseek(f,0,SEEK_END) && (n=ftell(f))>0 && n<(16<<20) &&
       !fseek(f,0,SEEK_SET) && (data=malloc((size_t)n)) &&
       fread(data,1,(size_t)n,f)==(size_t)n &&
       wasm_module_load(data,(size_t)n,&v->m,err,sizeof err)==WASM_OK) {
        WasmInfo info;
        wasm_module_info(v->m,&info);
        ok=info.memory_exported && info.mem_pages<=6200 &&
           wasm_instance_new(v->m,&v->i)==WASM_OK;
    }
    free(data);
    if(fclose(f)) ok=0;
    if(!ok) drop(v);
    return ok;
}
static int invoke(VM *v,const char *entry,Result *r) {
    uint32_t f=0,a=1,b=0;
    char err[128]={0};
    *r=(Result){0};
    int ok=wasm_find_export_func(v->m,entry,&f,&a,&b) && !a && b==1 &&
       wasm_call(v->i,f,NULL,0,WASM_STEP_LIMIT_DEFAULT,&r->code,&r->stats,err,sizeof err)==WASM_OK &&
       wasm_mem_read_u64s(v->i,0,&r->value,1)==WASM_OK && r->value<=UINT32_MAX;
    erase(err,sizeof err);
    if(!ok) fprintf(stderr,"call failed %s\n",entry);
    return ok;
}
static int step(VM *v,const char *entry,const uint32_t seed[8],
        const uint32_t *in,size_t len,uint32_t *out,size_t n,int verbose) {
    uint64_t sd[8]={0},buf[52]={0},wide[29]={0};
    int ok=0;
    Result r={0};
    if(len>51 || n>28) goto end;
    wasm_mem_zero(v->i);
    for(size_t j=0;j<8;j++) sd[j]=seed[j];
    buf[0]=len;
    for(size_t j=0;j<len;j++) buf[j+1]=in[j];
    if(wasm_mem_write_u64s(v->i,192,sd,8)!=WASM_OK ||
       wasm_mem_write_u64s(v->i,256,buf,1+len)!=WASM_OK) goto end;
    erase(sd,sizeof sd);
    if(!invoke(v,entry,&r) || wasm_mem_read_u64s(v->i,WIDE,wide,n+1)!=WASM_OK) goto end;
    if(verbose && !summary) fprintf(stderr,"%s in=%zu status=%llu value=%llu count=%llu steps=%llu depths=%u/%u/%u/%u\n",
        entry,len,r.code,r.value,wide[0],r.stats.steps,r.stats.max_call_depth,r.stats.max_vstack,
        r.stats.max_lstack,r.stats.max_ctrl_depth);
    if(!out) { ok=r.code==2 && r.value==1 && !wide[0]; goto end; }
    if(r.code || r.value!=n || wide[0]!=n) goto end;
    for(size_t j=0;j<n;j++) {
        if(wide[j+1]>UINT32_MAX) goto end;
        out[j]=(uint32_t)wide[j+1];
    }
    ok=1;
end:
    erase(sd,sizeof sd); erase(buf,sizeof buf); erase(wide,sizeof wide);
    erase(&r,sizeof r);
    return ok;
}
/* Only this function handles a seed. Fresh mode calls it after fork. */
static int produce(Public *pub,unsigned id,int fresh,int with_fill,unsigned bit) {
    unsigned char raw[32]={0};
    uint32_t seed[8]={0},in[51]={0},out[28]={0};
    int ok=0;
    VM v={0};
    if(fresh) {
        if(getentropy(raw,sizeof raw)) goto end;
        for(size_t j=0;j<32;j++) seed[j/4]|=(uint32_t)raw[j]<<(8*(j%4));
        erase(raw,sizeof raw);
    } else {
        for(unsigned j=0;j<8;j++) seed[j]=(11u+10u*id+j)*0x9e3779b1u;
    }
    if(!load_vm(&v,online) || !step(&v,"wkAttKey",seed,NULL,0,pub->pk,16,!fresh)) goto end;
    memcpy(in,T4_STMT,sizeof T4_STMT);
    memcpy(in+8,cd,sizeof cd);
    in[16]=2; in[17]=1; in[18]=2; in[19]=4;
    in[24]=bit;
    memcpy(in+25,T4_RID,sizeof T4_RID);
    memcpy(in+33,T4_FIX_S6+1,16*sizeof *in);
    in[49]=bit ? T4_FIX_S6[0] : 0;
    if(!step(&v,"wkAttSign",seed,in,51,out,28,!fresh) ||
       out[0]!=1 || out[1]!=UINT32_MAX || out[2]!=16 || out[3]!=24) goto end;
    memcpy(pub->att,out+4,sizeof pub->att);
    drop(&v);
    if(with_fill) {
        if(!load_vm(&v,certmod) || !step(&v,"wkFillCert",seed,NULL,0,pub->fill,24,!fresh)) goto end;
        if(!fresh && !step(&v,"wkFillCert",seed,in,1,NULL,0,1)) goto end;
    }
    ok=1;
end:
    erase(raw,sizeof raw); erase(seed,sizeof seed); erase(in,sizeof in); erase(out,sizeof out);
    drop(&v);
    return ok;
}

typedef enum { BASE, OLD, KEY, STMT, ONE, TWO, REPEAT, OUTPUT, SWAP, QUOTE, BADATT, SHORTATT } Challenge;
static int put(VM *v,size_t off,const uint32_t *p,size_t n,size_t bound) {
    uint64_t w[2618];
    if((off&7) || off<192 || n>2618 || off>bound || n>(bound-off)/8 ||
       bound>192+NSLOTS*8 || bound>wasm_mem_bytes(v->i)) return 0;
    for(size_t j=0;j<n;j++) w[j]=p[j];
    return wasm_mem_write_u64s(v->i,off,w,n)==WASM_OK;
}
static int image(VM *v,const Public p[N],unsigned bit,Challenge what) {
    static const unsigned off[]={2248,18656,18680,174336,182536,182936,183072,188360,188440,211328};
    static const unsigned count[]={5,3,39,1,50,17,3,10,18,2618};
    uint32_t members[1+16*N]={N},certificate[1+40*N]={N},tail[3+40*N]={1,bit,N};
    wasm_mem_zero(v->i);
    for(unsigned j=0;j<N;j++) {
        memcpy(members+1+16*j,p[j].pk,sizeof p[j].pk);
        uint32_t *a=certificate+1+40*j,*b=tail+3+40*j;
        if(what==OLD) memcpy(a,T4_CERT_SIGS[j],40*sizeof *a);
        else {
            unsigned which=what==REPEAT ? 0 : j;
            memcpy(a,p[which].pk,sizeof p[j].pk);
            if(what==KEY) which=(j+1)%N;
            memcpy(a+16,what==SWAP?p[j].att:p[which].fill,sizeof p[j].fill);
        }
        memcpy(b,p[j].pk,sizeof p[j].pk);
        memcpy(b+16,what==OUTPUT?p[j].fill:p[j].att,sizeof p[j].att);
    }
    if(what==ONE) certificate[0]=1;
    if(what==TWO) certificate[0]=2;
    if(what==BADATT) tail[3+16+16]^=1;
    if(what==SHORTATT) tail[2]=N-1;
    if(!put(v,192,members,1+16*N,2248)) return 0;
    for(unsigned j=0;j<10;j++) {
        const T4FixSpan *s=T4_FIX_SPANS+j;
        uint32_t tmp[2618];
        if(s->off!=off[j] || s->count!=count[j]) return 0;
        memcpy(tmp,s->words,s->count*sizeof *tmp);
        if(j==5 && what==QUOTE) tmp[0]=2;
        if(j==6 && what==STMT) tmp[2]=3;
        size_t bound=j==6?183232:(j==9?234216:off[j+1]);
        if(!put(v,s->off,tmp,s->count,bound)) return 0;
    }
    return put(v,183232,certificate,1+40*certificate[0],188360) &&
           put(v,234216,tail,3+40*tail[2],192+NSLOTS*8);
}
static int expect(VM *v,const char *entry,const Public p[N],unsigned bit,Challenge what,
                  unsigned status,unsigned word,const char *label) {
    Result r={0};
    if(!image(v,p,bit,what) || !invoke(v,entry,&r)) return 0;
    if(label && !summary) {
        printf("%s %s bit=%u status=%llu value=%llu steps=%llu\n",label,entry,bit,r.code,r.value,r.stats.steps);
        fflush(stdout);
    }
    if(r.code!=status || r.value!=word) {
        fprintf(stderr,"unexpected %s wanted %u/%u got %llu/%llu\n",entry,status,word,r.code,r.value);
        return 0;
    }
    return 1;
}
static int checks(const Public p[N],unsigned bit,int first) {
    static const struct {
        const char *name; Challenge change; unsigned cert,att,status,value;
    } tests[]={
        {"old-certificate",OLD,0,1,2,6},
        {"matching",BASE,1,1,0,1},
        {"wrong-signer",KEY,0,1,2,6},
        {"wrong-statement",STMT,0,1,2,6},
        {"one-signer",ONE,0,1,2,6},
        {"two-distinct",TWO,1,1,0,1},
        {"same-signer-thrice",REPEAT,0,1,2,6},
        {"fill-as-output",OUTPUT,1,0,2,6},
        {"output-as-fill",SWAP,0,1,2,6},
        {"changed-quote",QUOTE,1,0,2,6},
        {"changed-att",BADATT,1,0,2,6},
        {"two-of-three-att",SHORTATT,1,0,2,6}
    };
    VM full={0}, test={0};
    int ok=0;
    for(unsigned j=0;j<N;j++) {
        for(unsigned k=0;k<N;k++) {
            if((j!=k && !memcmp(p[j].pk,p[k].pk,sizeof p[j].pk)) ||
               !memcmp(p[j].pk,T4_CERT_SIGS[k],sizeof p[j].pk)) goto done;
        }
        if(!memcmp(p[j].pk,T4_CERT_SIGS[3],sizeof p[j].pk)) goto done;
    }
    if(!load_vm(&full,online) || !load_vm(&test,diag)) goto done;
    if(!bit) {
        ok=expect(&test,"observeCert",p,0,BASE,0,1,"signed-zero") &&
           expect(&test,"observeOutput",p,0,BASE,2,5,"signed-zero") &&
           expect(&full,"settleT4",p,0,BASE,2,5,"signed-zero") &&
           expect(&full,"settleT4",p,1,BASE,2,6,"unsigned-bit-change");
        goto done;
    }
    size_t n=first?1:sizeof tests/sizeof tests[0];
    for(size_t j=0;j<n;j++) {
        const char *l=tests[j].name;
        Challenge q=tests[j].change;
        if(!expect(&test,"observeCert",p,1,q,0,tests[j].cert,l) ||
           !expect(&test,"observeOutput",p,1,q,tests[j].att?0:2,tests[j].att?1:6,l) ||
           !expect(&full,"settleT4",p,1,q,tests[j].status,tests[j].value,l)) goto done;
    }
    ok=1;
done:
    drop(&full); drop(&test);
    return ok;
}

/* Local test supervision. Every fork precedes that worker's entropy call.
   A worker sends one public record, tears down both signing instances,
   then checks the common public image. No worker can access another seed. */
static int transfer(int fd,void *p,size_t n,int send) {
    unsigned char *b=p;
    while(n) {
        ssize_t z=send?write(fd,b,n):read(fd,b,n);
        if(z<0 && errno==EINTR) continue;
        if(z<=0) return 0;
        n-=(size_t)z; b+=z;
    }
    return 1;
}
static int worker(unsigned me,int down,int up,unsigned bit) {
    Public mine={0},all[N];
    VM vm={0};
    int ok=produce(&mine,me,1,1,bit) && transfer(up,&mine,sizeof mine,1);
    if(close(up)) ok=0;
    if(ok) ok=transfer(down,all,sizeof all,0) && !memcmp(all+me,&mine,sizeof mine);
    if(close(down)) ok=0;
    if(ok) ok=load_vm(&vm,online) && expect(&vm,"settleT4",all,bit,BASE,bit?0:2,bit?1:5,NULL);
    drop(&vm);
    return ok;
}
static int fresh_run(unsigned bit,Public p[N]) {
    int feed[N]={-1,-1,-1},ok=1;
    pid_t child[N]={0};
    for(unsigned j=0;j<N && ok;j++) {
        int down[2],up[2];
        if(pipe(down)) { ok=0; break; }
        if(pipe(up)) { close(down[0]); close(down[1]); ok=0; break; }
        child[j]=fork();
        if(!child[j]) {
            close(up[0]); close(down[1]);
            for(unsigned k=0;k<j;k++) close(feed[k]);
            _exit(worker(j,down[0],up[1],bit)?0:1);
        }
        close(down[0]); close(up[1]);
        feed[j]=down[1];
        unsigned char extra;
        ok=child[j]>0 && transfer(up[0],p+j,sizeof p[j],0) && read(up[0],&extra,1)==0;
        close(up[0]);
        for(unsigned k=0;k<N && ok;k++) {
            if((k<j && !memcmp(p[j].pk,p[k].pk,sizeof p[j].pk)) ||
               !memcmp(p[j].pk,T4_CERT_SIGS[k],sizeof p[j].pk)) ok=0;
        }
        if(!memcmp(p[j].pk,T4_CERT_SIGS[3],sizeof p[j].pk)) ok=0;
    }
    for(unsigned j=0;j<N;j++) {
        if(feed[j]>=0) {
            if(ok) ok=transfer(feed[j],p,N*sizeof *p,1);
            close(feed[j]);
        }
        if(child[j]>0) {
            int s=0;
            pid_t w;
            do { w=waitpid(child[j],&s,0); } while(w<0 && errno==EINTR);
            if(w!=child[j] || !WIFEXITED(s) || WEXITSTATUS(s)!=0) ok=0;
        } else ok=0;
    }
    if(!ok) return 0;
    VM vm={0};
    ok=load_vm(&vm,online) && expect(&vm,"settleT4",p,bit,BASE,bit?0:2,bit?1:5,"verifier");
    if(ok) ok=expect(&vm,"settleT4",p,bit,OLD,2,6,"fresh-with-old") &&
              expect(&vm,"settleT4",p,bit,BADATT,2,6,"fresh-bad-output");
    drop(&vm);
    if(ok) printf("fresh bit=%u 3/3 workers verified status=%u value=%u distinct public keys\n",
        bit,bit?0:2,bit?1:5);
    return ok;
}
int main(int argc,char **argv) {
    struct rlimit none={0,0};
    Public p[N]={0};
    if(argc==6 && !strcmp(argv[5],"--summary")) summary=1;
    if(argc!=5+summary || setrlimit(RLIMIT_CORE,&none) || signal(SIGPIPE,SIG_IGN)==SIG_ERR) return 2;
    online=argv[2]; certmod=argv[3]; diag=argv[4];
    if(!strcmp(argv[1],"fresh")) {
        Public q[N]={0};
        if(!fresh_run(1,p) || !fresh_run(0,q)) return 1;
        for(unsigned j=0;j<N;j++) for(unsigned k=0;k<N;k++)
            if(!memcmp(p[j].pk,q[k].pk,sizeof p[j].pk)) return 1;
        puts("two independent fresh committees, no repeated public key");
        return 0;
    }
    int first=!strcmp(argv[1],"old");
    unsigned bit=strcmp(argv[1],"zero")!=0;
    if(!first && bit && strcmp(argv[1],"cases")) return 2;
    for(unsigned j=0;j<N;j++) if(!produce(p+j,j,0,!first,bit)) return 1;
    int ok=checks(p,bit,first);
    if(ok) printf("pass %s\n",argv[1]);
    return ok?0:1;
}
