/* Preserve the same client observations and exact ownership checks. */
#define main original_author_matrix
#include "../author/cases.c"
#undef main
#include <sys/stat.h>

int main(void) {
  static const char argument[] = "REFUSE_OPEN";
  static const char proof[] =
    "{\"channel\":3,\"extra\":0,\"pipe\":1,\"controls\":4,\"hint\":1}";
  McpCall call = {MCP_EXPLAIN,{argument,sizeof argument-1}};
  struct stat info;
  int file, high;
  horizon = now_ms()+8500;
  REQUIRE(!socketpair(AF_UNIX,SOCK_STREAM,0,sockets));
  file = open("build/langc-author",O_RDONLY|O_NOFOLLOW);
  REQUIRE(file>=3 && file<64 && !fstat(file,&info) && S_ISREG(info.st_mode));
  high = fcntl(sockets[1],F_DUPFD,96);
  REQUIRE(high>=96 && high<128 && fcntl(high,F_GETFD)==0);
  REQUIRE(!fcntl(file,F_GETFD) && !fcntl(sockets[0],F_GETFD));
  REQUIRE(!setenv("BARTER_TEST_PARENT_ONLY","not-for-child",1));
  REQUIRE(serve_author_available());
  begin(call);
  observe(FINISH,AUTHOR_RESULT,0,1);
  REQUIRE(ordinal==1 && invalid==1 && starts==1 && reaps==1);
  REQUIRE(report.outcome==MCP_SUCCESS && report.object.data==result &&
          report.object.len==sizeof proof-1 && !memcmp(result,proof,sizeof proof-1));
  REQUIRE(!fcntl(file,F_GETFD) && !fcntl(high,F_GETFD) &&
          !fcntl(sockets[0],F_GETFD) && !fcntl(sockets[1],F_GETFD));
  REQUIRE(!close(high) && !close(file) && !close(sockets[0]) && !close(sockets[1]));
  REQUIRE(printf("author descriptor proof channel 3 extra 0 pipe 1 controls 4 hint 1\n")>0);
  return fflush(stdout)!=0;
}
