/* Standalone synthetic oracle. This is never linked to the interpreter,
   the settlement harness, or the fresh workers. It has no input channel. */
#define main original_reference_main
#include "../cryptotool.c"
#undef main

/* Independently check all four legacy rows without importing the driver. */
static int legacy(uint32_t rows[4][40]) {
    char line[512];
    FILE *in = fopen("test/wrktool.c","r");
    unsigned n = 0;
    if (!in) return 0;
    while (fgets(line,sizeof line,in) && !strstr(line," T4_CERT_SIGS[4][40] = {")) {}
    while (fgets(line,sizeof line,in) && strncmp(line,"};",2)) {
        char *s = line;
        while ((s = strstr(s,"0x")) != NULL) {
            unsigned v;
            int used = 0;
            if (n == 160 || sscanf(s,"0x%8xu%n",&v,&used)!=1 || used!=11) {
                fclose(in);
                return 0;
            }
            rows[n/40][n%40] = v;
            n++;
            s += used;
        }
    }
    int ok = n==160 && !ferror(in) && !feof(in);
    return fclose(in)==0 && ok;
}

static int vector(const PoseidonParams *pp,unsigned base,uint32_t row[40]) {
    uint32_t sd[8];
    Fe sk,m,s,e,x,y;
    G1 rp,pk,lhs,ep,rhs;
    U256 eu;
    unsigned bad=0;
    for(unsigned j=0;j<8;j++) sd[j]=base?(base+j)*0x9e3779b1u:0;
    at_sk_ref(sd,&sk);
    at_key_ref(sd,row,&bad);
    sc_msg_pair(&m,pp,0,1,2);
    sc_sign_fe(&rp,&s,&e,&pk,&sk,&m);
    sc_mul_g(&lhs,&s);
    fe_to_u256(&eu,&e);
    g1_mul(&ep,&pk,&eu);
    g1_add(&rhs,&rp,&ep);
    if(bad || fe_is_zero_ref(&sk) || !g1_on_curve(&rp) || !g1_on_curve(&pk) ||
       !fe_eq(&lhs.x,&rhs.x) || !fe_eq(&lhs.y,&rhs.y)) return 0;
    sc_mont(&x,&rp.x,&BN254_FP);
    sc_mont(&y,&rp.y,&BN254_FP);
    for(unsigned j=0;j<8;j++) {
        row[16+j]=x.w[j]; row[24+j]=y.w[j]; row[32+j]=s.w[j];
    }
    return 1;
}
int main(void) {
    const unsigned cases[]={10,11,21,31,0};
    PoseidonParams pp;
    poseidon_params(&pp,&BN254_FR);
    uint32_t row[40], old[4][40];
    if (!legacy(old)) return 1;
    for(unsigned i=0;i<4;i++) {
        if(!vector(&pp,10*(i+1),row) || memcmp(row,old[i],sizeof row)) return 2;
    }
    for(unsigned i=0;i<sizeof cases/sizeof cases[0];i++) {
        if(!vector(&pp,cases[i],row)) return 3;
        printf("0 24 24");
        for(unsigned j=16;j<40;j++) printf(" %u",row[j]);
        putchar('\n');
    }
    puts("2 1");
    puts("2 1");
    fputs("reference equation passed, 4 legacy rows matched, 5 signatures and 2 invalid lengths\n",stderr);
    return ferror(stdout)?4:0;
}
