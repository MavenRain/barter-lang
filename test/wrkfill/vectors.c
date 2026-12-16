/* Synthetic differential tests. Pass the concatenated guest and checks
   to guest, the source to eval and the compiled module to node/interp.
   The two forced-zero variants use eval and expect seven badShare rows. */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <stdint.h>
static void sample(FILE *out,unsigned base,const char *sep) {
    for(unsigned j=0;j<8;j++)
        fprintf(out,"%s%uw",j?sep:"",base?(base+j)*0x9e3779b1u:0);
}
static void direct(FILE *out,int eval) {
    static const unsigned which[]={10,11,21,31,0,11,31};
    const char *sep=eval?" ":",";
    for(unsigned j=0;j<7;j++) {
        unsigned n=j<5?0:j-4;
        fputs(eval?"wkFillCert ":"wkFillCert at:192:",out);
        sample(out,which[j],sep);
        fprintf(out,"%s%u",sep,n);
        if(n) fprintf(out,"%s0w",sep);
        if(n==2) fprintf(out,"%s4294967295w",sep);
        fputs(eval?"\n":" out:1 err:1 wide:524552:65536\n",out);
    }
}
static void tests(FILE *out) {
    for(unsigned j=0;j<2;j++) {
        fputs("u2Good ",out); sample(out,j?31:11," "); fputc(' ',out);
        sample(out,j?11:21," "); fputc('\n',out);
        fputs("u2Reject ",out); sample(out,j?31:11," "); fputc('\n',out);
    }
}
int main(int argc,char **argv) {
    if(argc!=3 || !argv[2][0]) return 2;
    int mode=!strcmp(argv[1],"guest")?1:!strcmp(argv[1],"eval")?2:
             !strcmp(argv[1],"node")?3:!strcmp(argv[1],"interp")?4:0;
    if(!mode) return 2;
    int fds[2];
    if(pipe(fds)) return 3;
    FILE *out=fdopen(fds[1],"w");
    if(!out) return 4;
    if(mode==1) tests(out); else direct(out,mode==2);
    if(ferror(out) || fclose(out) || dup2(fds[0],0)<0 || close(fds[0])) return 5;
    if(mode<=2)
        execl("build/langc","build/langc","--kit","eval",argv[2],"-",(char *)NULL);
    else if(mode==3)
        execlp("node","node","--liftoff-only","--wasm-lazy-compilation",
              "test/run-wasm.mjs",argv[2],"-",(char *)NULL);
    else
        execl("build/barterd","build/barterd","call",argv[2],"-",(char *)NULL);
    return 6;
}
