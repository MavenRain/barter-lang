/* BTR1 describes only the fixed public example. Its signer lists and
   session bytes are claims, never a trust anchor or proof of freshness.
   No log entry, successor state or interactive material is accepted. */
#include "member.h"
#include <string.h>

static const unsigned char ids[96]={
  0xe7,0x61,0x38,0x89,0x24,0x30,0x25,0x68,0x52,0x15,0x22,0x49,0x64,0x44,0xe3,0xaf,
  0xa4,0x92,0xea,0xc4,0xc6,0xa3,0xbc,0x2f,0xf9,0xdf,0x66,0xe8,0x24,0x96,0x42,0xa3,
  0x12,0x61,0xa6,0x95,0x94,0xe1,0x3e,0xee,0xa9,0x35,0xf4,0xd3,0x5b,0x7d,0x91,0x50,
  0x56,0x83,0x84,0x63,0x3f,0x75,0x44,0xae,0xbb,0xe2,0xbb,0x41,0x55,0xaa,0xcc,0x9c,
  0xf4,0xaa,0x8e,0x04,0xbe,0xb9,0x4d,0x6e,0x13,0x37,0x6d,0x0b,0xd6,0x00,0x8e,0x71,
  0x7a,0x61,0xc5,0xa6,0x39,0x3d,0x7e,0x54,0x60,0x2c,0xaf,0x36,0x6f,0xfb,0x2d,0xb9
};
static void encode(unsigned char *b,const uint32_t *p,unsigned n) {
  unsigned i;
  for (i=0;i<n;i++) mb_put(b+4*i,p[i]);
}
static void decode(uint32_t *p,const unsigned char *b,unsigned n) {
  unsigned i;
  for (i=0;i<n;i++) p[i]=mb_get(b+4*i);
}
static int prefix(const Member *m,unsigned char *b,unsigned bit) {
  unsigned n=m->args.n;
  if (n<2 || n>4 || bit>1 || m->pub[2]!=n || !mb_context_matches(m->pub) ||
      m->args.pf!=m->pub[3] || memcmp(m->pub+12,mb_profiles[m->args.pf].digest,32)) return 0;
  memcpy(b,"BTR1",4); mb_put(b+4,1); mb_put(b+8,92+64*n); mb_put(b+12,1);
  mb_put(b+16,bit); mb_put(b+20,bit?0:2); mb_put(b+24,bit?1:5); mb_put(b+28,0);
  encode(b+32,m->pub,60);
  memcpy(b+272,ids,sizeof ids);
  return 1;
}
int mb_record(Member *m,unsigned char *b,size_t cap,size_t *size) {
  unsigned i,n=m->args.n,bit=m->res.bit;
  *size=0;
  if (m->res.why || !mb_verified(m) || m->args.verify || !m->args.module[MB_FILL] ||
      m->res.outcome!=(bit?FILLED:BELOW) || !mb_unique(m->rows,n) ||
      cap<368+256*n || !prefix(m,b,bit)) return mb_fail(m,ABI);
  for (i=0;i<n;i++) {
    const MbRow *row=m->rows+i;
    unsigned char *p=b+368+256*i;
    encode(p,row->key,16);
    encode(p+64,row->fill,24);
    encode(p+160,row->att,24);
  }
  *size=368+256*n;
  return 1;
}
int mb_decode(Member *m,const unsigned char *b,size_t size,const unsigned char *keys,size_t keylen) {
  unsigned char expected[368];
  unsigned i,n=m->args.n,bit;
  if (m->res.why) return 0;
  m->checked=0;
  if (!b || !keys || n<2 || n>4 || keylen!=64*n || size!=368+256*n) return mb_fail(m,PUBLIC);
  bit=mb_get(b+16);
  /* Reconstruct the only possible prefix using trusted context. Neither
     a count nor an ID in the record can select a layout or program. */
  if (!prefix(m,expected,bit) || memcmp(expected,b,sizeof expected)) return mb_fail(m,PUBLIC);
  for (i=0;i<n;i++) {
    MbRow *row=m->rows+i;
    const unsigned char *p=b+368+256*i;
    if (memcmp(p,keys+i*64,64)) return mb_fail(m,PUBLIC);
    decode(row->key,keys+i*64,16);
    decode(row->fill,p+64,24);
    decode(row->att,p+160,24);
  }
  if (!mb_unique(m->rows,n)) return mb_fail(m,PUBLIC);
  m->res.bit=bit;
  return 1;
}
int mb_verify(Member *m) {
  unsigned char *pub=NULL,*roster=NULL,*b=NULL;
  size_t np=0,nr=0,nb=0;
  int ok;
  if (!m->args.verify) return mb_fail(m,USAGE);
  m->res.verify=1;
  ok=mb_deadline(m) &&
     mb_file(m,m->args.public_path,MB_CTX,&pub,&np) && mb_public(m,pub,np) &&
     mb_file(m,m->args.members,256,&roster,&nr) &&
     mb_file(m,m->args.record,MB_RECORD,&b,&nb) &&
     mb_decode(m,b,nb,roster,nr) && mb_open_vm(m,MB_ON) && mb_settle(m,m->res.bit);
  mb_release(m,pub,np); mb_release(m,roster,nr); mb_release(m,b,nb);
  return ok && mb_time(m,ROUND,NULL);
}
