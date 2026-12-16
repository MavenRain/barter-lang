/* Strict argv and public diagnostics shared by the member and offline reader.
   argv[0] is the subcommand. These functions never dispatch a command. */
#include "member.h"
#include "layout.h"
#include <limits.h>
#include <stdio.h>
#include <string.h>

uint32_t mb_get(const unsigned char *s) {
  return (uint32_t)s[0] | (uint32_t)s[1]<<8 | (uint32_t)s[2]<<16 | (uint32_t)s[3]<<24;
}
void mb_put(unsigned char *s,uint32_t x) {
  unsigned i;
  for (i=0;i<4;i++) { s[i]=(unsigned char)x; x>>=8; }
}
static int number(const char *s,uint64_t max,uint64_t *out) {
  uint64_t x=0;
  if (!*s || (*s=='0' && s[1])) return 0;
  for (;*s;s++) {
    unsigned d=(unsigned)(*s-'0');
    if (d>9 || d>max || x>(max-d)/10) return 0;
    x=x*10+d;
  }
  *out=x;
  return 1;
}
static const char record_flag[]="--t4-record-fd";
static int descriptor(const char *s) {
  uint64_t x;
  return s && number(s,INT_MAX,&x) && x>=3?(int)x:-1;
}
int mb_record_candidate(const char *flag,const char *value) {
  return flag && !strcmp(flag,record_flag)?descriptor(value):-1;
}
static int address(const char *s,unsigned *base) {
  uint64_t x;
  if (strncmp(s,"127.0.0.1:",10) || !number(s+10,65535,&x) || !x) return 0;
  *base=(unsigned)x;
  return 1;
}
static int session(const char *s,unsigned char *sid) {
  const char *hex="0123456789abcdef";
  unsigned i,any=0;
  if (strlen(s)!=64) return 0;
  for (i=0;i<32;i++) {
    const char *a=strchr(hex,s[2*i]),*b=strchr(hex,s[2*i+1]);
    if (!a || !b) return 0;
    sid[i]=(unsigned char)((a-hex)*16+(b-hex));
    any|=sid[i];
  }
  return any!=0;
}
MbWhy mb_ports(const MbArgs *a) {
  unsigned i,j;
  if (a->n<2 || a->n>4 || a->me>=a->n) return MAP;
  for (i=0;i<4;i++) {
    unsigned p=a->port[i];
    if (i>=a->n) { if (p) return MAP; continue; }
    if (!p || p>65536u-a->n) return MAP;
    for (j=0;j<i;j++)
      if (p<a->port[j]+a->n && a->port[j]<p+a->n) return MAP;
  }
  return OK;
}
MbWhy mb_args(MbArgs *a,int argc,const char *const *argv) {
  static const char *const names[]={
    "--me","--n","--listen","--wrk","--wrkon","--circ","--profile","--session","--public",
    "--private-fd","--peer","--settle-s13b","--timeout","--limit","--stats",record_flag,
    "--record","--members"
  };
  const unsigned reader=(1u<<4)|(1u<<8)|(1u<<16)|(1u<<17);
  unsigned seen=0,listen=0;
  int i;
  memset(a,0,sizeof *a);
  a->priv=a->export_fd=-1;
  a->timeout=300000; a->limit=WASM_STEP_LIMIT_DEFAULT;
  if (argc<1 || !argv || !argv[0]) return USAGE;
  a->verify=!strcmp(argv[0],"verify-t4");
  if (!a->verify && strcmp(argv[0],"member")) return USAGE;
  for (i=1;i<argc;i++) {
    unsigned k;
    uint64_t x;
    const char *v;
    if (!argv[i]) return USAGE;
    for (k=0;k<sizeof names/sizeof names[0];k++) if (!strcmp(argv[i],names[k])) break;
    if (k==sizeof names/sizeof names[0] || (k!=10 && (seen&(1u<<k)))) return USAGE;
    if (a->verify ? !((reader|(3u<<12))&(1u<<k)) : k>=16) return USAGE;
    seen|=1u<<k;
    if (k==14) { a->stats=1; continue; }
    if (++i>=argc || !(v=argv[i]) || !*v || !strcmp(v,"-") || !strncmp(v,"--",2)) return USAGE;
    switch (k) {
      case 0: if (!number(v,3,&x)) return USAGE;
              a->me=(unsigned)x; break;
      case 1: if (!number(v,4,&x) || x<2) return USAGE;
              a->n=(unsigned)x; break;
      case 2: if (!address(v,&listen)) return USAGE; break;
      case 3: a->module[MB_WRK]=v; break;
      case 4: a->module[MB_ON]=v; break;
      case 5: a->circ=v; break;
      case 6: if (!strcmp(v,"1/1")) a->pf=0;
              else if (!strcmp(v,"4/3")) a->pf=1;
              else if (!strcmp(v,"64/32")) a->pf=2;
              else return USAGE;
              break;
      case 7: if (!session(v,a->sid)) return USAGE; break;
      case 8: a->public_path=v; break;
      case 9: case 15: {
        int fd=descriptor(v);
        if (fd<0) return USAGE;
        if (k==9) a->priv=fd; else a->export_fd=fd;
        break;
      }
      case 10:
        if (v[0]<'0' || v[0]>'3' || v[1]!='=') return MAP;
        x=(unsigned)(v[0]-'0');
        if (a->port[x]) return MAP;
        if (!address(v+2,&a->port[x])) return USAGE;
        break;
      case 11: a->module[MB_FILL]=v; break;
      case 12: if (!number(v,3600000,&x) || !x) return USAGE;
               a->timeout=(unsigned)x; break;
      case 13: if (!number(v,WASM_STEP_LIMIT_DEFAULT,&x) || !x) return USAGE;
               a->limit=x; break;
      case 16: a->record=v; break;
      case 17: a->members=v; break;
      default: return USAGE;
    }
  }
  if (a->verify) return (seen&reader)==reader?OK:USAGE;
  if ((seen&1023u)!=1023u || (!a->pf && a->module[MB_FILL]) ||
      (a->export_fd>=0 && (!a->module[MB_FILL] || a->export_fd==a->priv))) return USAGE;
  if (a->me>=a->n || a->port[a->me]) return MAP;
  a->port[a->me]=listen;
  return mb_ports(a);
}

unsigned mb_port(const MbArgs *a,unsigned peer) {
  if (peer>=a->n || peer==a->me) return 0;
  return a->me<peer?a->port[peer]+a->me:a->port[a->me]+peer;
}
unsigned mb_retry(unsigned failures,int connected) {
  return connected?0:failures<4?20u<<failures:250u;
}
int mb_fail(Member *m,MbWhy why) {
  if (m->res.why==OK) m->res.why=why;
  return 0;
}
int mb_add(Member *m,uint64_t *total,uint64_t n) {
  if (n>UINT64_MAX-*total) return mb_fail(m,ABI);
  *total+=n;
  return 1;
}
int mb_code(MbWhy w) {
  if (w==OK) return 0;
  if (w==REJECT) return 1;
  if (w<=LISTEN) return 2;
  if (w<=OUTPUT) return 3;
  if (w<=IO_ERROR) return 4;
  if (w<=ROUND) return 5;
  if (w<=CHECK) return 6;
  return w==INTERRUPT?130:143;
}
static const char *field(char buf[16],unsigned v) {
  if (v==MB_NONE) return "-";
  snprintf(buf,16,"%u",v);
  return buf;
}
int mb_line(const MbResult *r,char *s,size_t cap) {
  static const char *const reasons[] = LAYOUT_REASON_NAMES;
  static const char *const names[]={"","guest_reject","bad_config","host_halt",
                                    "lost_link","late_message","bad_message"};
  static const char *const details[]={
    "","","usage","map","file","public","private","circuit","listen",
    "entropy","memory","module","abi","trap","limit","system","output",
    "refused","connect","eof","reset","pipe","io","read","write","round",
    "length","count","magic","version","kind","session","sender","recipient","origin",
    "stage","order","slot","batch","chunk","truncated","trailing","context","echo",
    "value","check","int","term"
  };
  static const char *const outcomes[]={"na","filled","unfilled","belowFloor"};
  static const char *const profiles[]={"1/1","4/3","64/32"};
  int n;
  if (r->why==OK) {
    if (r->pf>2 || r->outcome>BELOW || r->bit>1) return -1;
    if (r->verify)
      n=snprintf(s,cap,"verify-t4 ok n=%u profile=%s bit=%u settle=%s\n",
                 r->n,profiles[r->pf],r->bit,outcomes[r->outcome]);
    else
      n=snprintf(s,cap,"member ok me=%u n=%u profile=%s bit=%u signed=1 settle=%s\n",
                 r->me,r->n,profiles[r->pf],r->bit,outcomes[r->outcome]);
  } else {
    int code=mb_code(r->why);
    char a[16],b[16],c[16],d[16];
    const char *name=code>6?"interrupted":names[code],*detail;
    if ((unsigned)r->why>=sizeof details/sizeof details[0] ||
        (r->why==REJECT && r->tag>9)) return -1;
    detail=r->why==REJECT?reasons[r->tag]:details[r->why];
    if (r->verify)
      n=snprintf(s,cap,"verify-t4 error reason=%s detail=%s tag=%s\n",name,detail,field(d,r->tag));
    else
      n=snprintf(s,cap,"member error reason=%s detail=%s stage=%s peer=%s slot=%s tag=%s\n",
                 name,detail,field(a,r->stage),field(b,r->peer),field(c,r->slot),field(d,r->tag));
  }
  return n>=0 && (size_t)n<cap?n:-1;
}
int mb_stats(const MbResult *r,char *s,size_t cap) {
  int n=snprintf(s,cap,"member stats calls=%llu steps=%llu sent=%llu received=%llu\n",
    (unsigned long long)r->calls,(unsigned long long)r->steps,
    (unsigned long long)r->sent,(unsigned long long)r->received);
  return n>=0 && (size_t)n<cap?n:-1;
}
