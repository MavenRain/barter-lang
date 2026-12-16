/* Private S14c interfaces. No command dispatch here. */
#ifndef BARTER_MEMBER_H
#define BARTER_MEMBER_H
#include <stdint.h>
#include <stddef.h>
#include <sys/types.h>
#include <poll.h>
#include "wasm_interp.h"

#define MB_MAX 65536u
#define MB_NONE UINT32_MAX
#define MB_LOCAL (UINT32_MAX-1u)
#define MB_CAST UINT32_MAX
#define MB_FRAME (84u+4u*MB_MAX)
#define MB_RECORD 1392u
#define MB_CTX 240u
#define MB_MODULE (16u*1024u*1024u)
#define MB_CIRCUIT (2u*1024u*1024u)
enum { MB_WRK, MB_ON, MB_FILL };
enum { HELLO=1, READY, POINT, CAST, ECHO };
enum { U=1,T,CH,Q,CK,CM,OP,OB,D,UB,WB,ZS,GS,GC,ON,ATT,
       B1=256,B2,REVEAL,OPEN,INPUT,RESULT,PK,FILL,DONE };
enum { NA, FILLED, UNFILLED, BELOW };
typedef enum {
  OK, REJECT, USAGE, MAP, FILE_ERROR, PUBLIC, PRIVATE, CIRCUIT, LISTEN,
  ENTROPY, MEMORY, MODULE, ABI, TRAP, LIMIT, SYSTEM, OUTPUT,
  REFUSED, CONNECT, END_LINK, RESET, BROKEN, IO_ERROR, LATE_READ, LATE_WRITE, ROUND,
  LENGTH, COUNT, MAGIC, VERSION, KIND, SESSION, SENDER, RECIPIENT, ORIGIN,
  STAGE, ORDER, SLOT, BATCH, CHUNK, TRUNCATED, TRAILING, CONTEXT, BAD_ECHO,
  VALUE, CHECK, INTERRUPT, TERMINATE, MB_NWHY
} MbWhy;
typedef struct {
  MbWhy why;
  uint32_t stage,peer,slot,tag;
  uint32_t me,n,pf,bit,outcome;
  int verify,stats;
  uint64_t calls,steps,sent,received;
} MbResult;
typedef struct {
  unsigned me,n,pf,port[4],timeout;
  uint64_t limit;
  unsigned char sid[32];
  const char *module[3], *circ,*public_path,*record,*members;
  int priv,export_fd,verify,stats;
} MbArgs;
typedef struct {
  unsigned a,h,u,g,w,m,b,linear,levels;
  uint32_t initial[8], digest[8];
} MbProfile;
extern const MbProfile mb_profiles[3];
typedef struct {
  uint32_t op,a,b,base,lin,level;
} MbGate;
typedef struct {
  MbGate gate[73535];
  uint32_t linear[73535],order[73535],and_gate[24676];
  uint32_t ls[358],es[358];
} MbCircuit;
typedef struct {
  uint32_t r0,r32,v,a0,b0,arec,wrec;
} MbCounts;
typedef struct {
  uint32_t stage,slot,batch,chunk,rows,words;
} MbRound;
typedef int (*MbVisit)(void *, const MbRound *);
typedef struct {
  uint32_t kind,from,to,origin,stage,round,slot,batch,chunk,words;
} MbFrame;
typedef struct {
  const uint32_t *data;
  uint32_t dest,slot,n;
} MbSegment;
typedef struct {
  int fd;
  uint32_t sent,received;
  unsigned char *tx,*rx;
  size_t tp,rp,tn,rn;
} MbLink;
typedef struct {
  MbFrame send,recv;
  const uint32_t *out;
  uint32_t *in;
} MbTransfer;
typedef struct {
  uint32_t key[16],fill[24],att[24];
} MbRow;
typedef struct {
  uint32_t origin[4][MB_MAX],echo[4][MB_MAX];
} MbBroadcast;
typedef struct {
  uint64_t wide[MB_MAX+1];
  uint32_t in[MB_MAX],out[MB_MAX];
} MbBuffer;
typedef struct {
  WasmModule *module;
  WasmInstance *instance;
} MbVM;
typedef struct {
  void *ctx;
  int (*entropy)(void *,void *,size_t);
  int (*now)(void *,uint64_t *);
  int (*stopped)(void *);
  void *(*alloc)(void *,size_t);
  void (*release)(void *,void *,size_t);
  ssize_t (*read)(void *,int,void *,size_t);
  ssize_t (*write)(void *,int,const void *,size_t);
  int (*poll)(void *,struct pollfd *,nfds_t,int);
  int (*close)(void *,int);
  int (*shutdown)(void *,int);
  WasmErr (*invoke)(void *,WasmInstance *,uint32_t,uint64_t,uint64_t *,WasmStats *,
                    WasmPoll,void *,int *);
} MbIO;
extern const MbIO mb_system;
typedef struct {
  const MbIO *io;
  MbArgs args;
  MbResult res;
  uint64_t deadline,shares[2];
  uint32_t pub[60],seed[8];
  int private_fd,export_fd,admitted,seeded,checked,finished,opened,committed;
  int private_flags,restore_private;
  int agreed,drained;
  int prepared,ready,bind_collision;
  /* Successful preprocessing retains u+m ARECs then m (x,y,z) triples. */
  size_t pool_words;
  uint32_t *pool;
  uint32_t done[4];
  unsigned revealed,collected;
  uint32_t c[4][4],coin_c[4];
  MbRow rows[4];
  /* Bind the public bytes and claim to the successful local check. */
  MbRow verified_rows[4];
  uint32_t verified_pub[60],verified_bit;
  MbLink link[4];
  MbVM vm[3];
  MbBuffer *buf;
  MbCircuit *circuit;
  MbBroadcast *cast;
} Member;

uint32_t mb_get(const unsigned char *);
void mb_put(unsigned char *,uint32_t);
void mb_wipe(void *,size_t);
int mb_fail(Member *,MbWhy);
int mb_add(Member *,uint64_t *,uint64_t);
int mb_line(const MbResult *,char *,size_t);
int mb_stats(const MbResult *,char *,size_t);
int mb_code(MbWhy);
int mb_record_candidate(const char *flag,const char *value);
MbWhy mb_args(MbArgs *,int,const char *const *);
int mb_command(int,const char *const *);
MbWhy mb_ports(const MbArgs *);
unsigned mb_port(const MbArgs *,unsigned);
unsigned mb_retry(unsigned,int);
int mb_protect(void);
Member *mb_start(const MbArgs *,MbResult *);
void *mb_alloc(Member *,size_t);
void mb_release(Member *,void *,size_t);
int mb_close(Member *,int *);
void mb_drop(Member *,MbResult *);
int mb_deadline(Member *);
int mb_timestamp(Member *,uint64_t *);
int mb_time(Member *,MbWhy,int *);
int mb_wait(Member *,struct pollfd *,nfds_t,MbWhy);
int mb_admit(Member *);
int mb_file(Member *,const char *,size_t,unsigned char **,size_t *);
int mb_public(Member *,const unsigned char *,size_t);
int mb_private(Member *);
int mb_seed(Member *);
int mb_prepare(Member *);
int mb_publish(Member *,int,int,MbResult *);

int mb_circuit(Member *,const unsigned char *,size_t);
int mb_digest(Member *);
int mb_counts(unsigned,unsigned,MbCounts *);
int mb_walk(unsigned,unsigned,unsigned,MbVisit,void *);
int mb_pair(unsigned,unsigned,unsigned,unsigned,unsigned *,unsigned *);
int mb_pad(const uint32_t *,unsigned,unsigned,uint32_t *,size_t);
int mb_coin(uint32_t,uint32_t,uint32_t *);
int mb_eval_size(unsigned,unsigned,unsigned,unsigned *,unsigned *);
int mb_segments(Member *,unsigned,unsigned,unsigned,const uint32_t *,size_t,MbSegment [64]);
int mb_open_c(Member *,unsigned,const uint32_t *,size_t);
int mb_header(const MbArgs *,const MbFrame *,unsigned char *,size_t,const uint32_t *);
MbWhy mb_parse(const MbArgs *,const MbFrame *,const unsigned char *,size_t,uint32_t *);
int mb_attach(Member *,unsigned,int);
int mb_mesh(Member *);
int mb_preprocess(Member *);
int mb_open_rows(Member *,const uint32_t *,unsigned,uint32_t *,unsigned,unsigned);
int mb_finish(Member *);
int mb_pump(Member *,MbTransfer [4]);
int mb_terminal(Member *);
int mb_broadcast(Member *,const MbRound *,const uint32_t *);
MbWhy mb_expired(int,int,int,int);
MbWhy mb_link_error(int,int);

const unsigned char *mb_reference(unsigned,size_t *);
int mb_load(Member *,unsigned,const unsigned char *,size_t);
int mb_open_vm(Member *,unsigned);
void mb_release_vm(MbVM *);
int mb_call(Member *,unsigned,const char *,size_t,size_t);
int mb_settle(Member *,unsigned);
int mb_verdict(Member *,uint64_t,uint64_t,unsigned);
int mb_sign_input(Member *,unsigned);
int mb_unique(const MbRow *,unsigned);
int mb_context_matches(const uint32_t *);
int mb_verified(const Member *);
int mb_record(Member *,unsigned char *,size_t,size_t *);
int mb_decode(Member *,const unsigned char *,size_t,const unsigned char *,size_t);
int mb_verify(Member *);
int mb_confirm(Member *,const uint32_t *);
int mb_completed(const Member *);
#endif
