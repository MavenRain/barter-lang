#define _DARWIN_C_SOURCE
#include "row.h"
#include "serve/entry.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <openssl/crypto.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int path_char(char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
         (c >= '0' && c <= '9') || c == '-' || c == '_' ||
         c == '.' || c == '~' || c == '/';
}

/* Resolve absolute directories one descriptor at a time. A shared
   ancestor, symlink or location inside the checkout is never suitable. */
int trusted_directory(const char *name, int private_only) {
  struct stat repo, st;
  char path[PATH_MAX], *p;
  int flags = O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC;
  if (!name || name[0] != '/' || strlen(name) >= sizeof path || stat(".",&repo))
    return -1;
  for (size_t i = 0; name[i]; ++i)
    if (!path_char(name[i])) return -1;
  strcpy(path,name);
  int dir = open("/",flags);
  p = path+1;
  while (dir >= 0) {
    char *slash = strchr(p,'/');
    if (slash) *slash = 0;
    if (!*p || !strcmp(p,".") || !strcmp(p,"..")) break;
    int next = openat(dir,p,flags);
    close(dir);
    dir = next;
    if (dir < 0) return -1;
    if (fstat(dir,&st) || (st.st_uid && st.st_uid != geteuid()) ||
        (st.st_mode & 0022) || (st.st_ino == repo.st_ino && st.st_dev == repo.st_dev))
      break;
    if (!slash) {
      if (st.st_uid == geteuid() && (!private_only || (st.st_mode & 07777) == 0700))
        return dir;
      break;
    }
    p = slash+1;
  }
  if (dir >= 0) close(dir);
  return -1;
}

static int open_private(int dir, const char *name) {
  struct stat st;
  int fd = openat(dir,name,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
  if (fd < 0) return -1;
  if (!fstat(fd,&st) && S_ISREG(st.st_mode) && st.st_uid == geteuid() &&
      (st.st_mode & 07777) == 0600 && st.st_nlink == 1) return fd;
  close(fd);
  return -1;
}

static int line(int dir, const char *name, char *out, size_t cap) {
  size_t used = 0;
  int fd = open_private(dir,name);
  if (fd < 0) return 0;
  while (used < cap) {
    ssize_t n = read(fd,out+used,cap-used);
    if (n < 0 && errno == EINTR && !interrupted) continue;
    if (n < 0) {
      close(fd);
      return 0;
    }
    if (!n) break;
    used += (size_t)n;
  }
  char extra;
  int eof = used < cap || read(fd,&extra,1) == 0;
  if (close(fd) || !used || !eof) return 0;
  if (out[used-1] == '\n') --used;
  if (!used || used == cap) return 0;
  for (size_t i = 0; i < used; ++i)
    if (out[i] < ' ' || out[i] > '~') return 0;
  out[used] = 0;
  return 1;
}

/* Apply the real seven-option parser before handing public routing
   data to a child. In particular userinfo and query strings are invalid. */
static int valid_https(Inputs *inputs) {
  char *args[] = {
    "langc","serve","--listen-port","1","--price-port","2",
    "--origin",TEST_ORIGIN,"--profile",TEST_NETWORK,"--counts","/unused",
    "--pay-to",inputs->recipient,"--facilitator",inputs->base,NULL
  };
  ServeConfig config;
  ServeTransportPolicy https = {SERVE_HTTPS,0};
  ServeArgumentResult parsed = serve_arguments(16,args,serve_candidates(),
                                                serve_references(),&https,&config);
  return parsed.route == SERVE_ARGS_SELECTED && parsed.config.reason == SERVE_CFG_OK;
}

static int unused(int dir) {
  struct stat st;
  return fstatat(dir,"attempt",&st,AT_SYMLINK_NOFOLLOW) && errno == ENOENT &&
    fstatat(dir,"nonce",&st,AT_SYMLINK_NOFOLLOW) && errno == ENOENT &&
    fstatat(dir,"transaction",&st,AT_SYMLINK_NOFOLLOW) && errno == ENOENT;
}

int read_inputs(Inputs *inputs, const char *path) {
  char payer[43], scope[sizeof APPROVAL];
  int dir = trusted_directory(path,1);
  if (dir < 0) return 0;
  if (line(dir,"approval",scope,sizeof scope) && !strcmp(scope,APPROVAL) &&
      line(dir,"facilitator",inputs->base,sizeof inputs->base) &&
      line(dir,"pay-to",inputs->recipient,sizeof inputs->recipient) &&
      line(dir,"payer",payer,sizeof payer) &&
      parse_address(payer,inputs->payer) && parse_address(inputs->recipient,inputs->payee) &&
      memcmp(inputs->payee,inputs->payer,20) && valid_https(inputs) && unused(dir)) {
    int fd = open_private(dir,"payer.key");
    if (fd >= 0 && !close(fd)) {
      inputs->dir = dir;
      return 1;
    }
  }
  close(dir);
  return 0;
}

int load_key(const Inputs *inputs, PayerKey *key) {
  char raw[67];
  unsigned char derived[20];
  int ok = line(inputs->dir,"payer.key",raw,sizeof raw) &&
    unhex(raw+(!strncmp(raw,"0x",2) ? 2 : 0),key->bytes,32) &&
    payer_address(key,derived) && !memcmp(derived,inputs->payer,20);
  OPENSSL_cleanse(raw,sizeof raw);
  if (!ok) OPENSSL_cleanse(key,sizeof *key);
  return ok;
}

int remember(int dir, const char *name, const char *value) {
  int fd = openat(dir,name,O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW,0600);
  if (fd < 0) return 0;
  int ok = write_all(fd,value,strlen(value)) && write_all(fd,"\n",1) && !fsync(fd);
  return !close(fd) && ok && !fsync(dir);
}

/* Never roll this marker back, even if the process dies before sending. */
int claim(int dir) {
  return unused(dir) && remember(dir,"attempt",APPROVAL);
}
