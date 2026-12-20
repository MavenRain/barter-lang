static void segment(int fd, const char *data, size_t n, size_t offset) {
  send_bytes(fd,data,n);
  watch(WATCH_FRAGMENT,(uint32_t)(offset+n),NULL);
  want_silence(fd);
  quiet();
}

static void spaces(int fd, size_t count) {
  static char block[16384];
  uint32_t span[2] = {htonl((uint32_t)' '),htonl((uint32_t)count)};
  REQUIRE(count && count <= 8388606);
  memset(block,' ',sizeof block);
  record_bytes(JOURNAL_REPEAT,span,sizeof span);
  while (count) {
    size_t n = count < sizeof block ? count : sizeof block;
    exact_write(fd,block,n);
    count -= n;
  }
  record_line(JOURNAL_GATE,"padding-written");
}

static void segments(void) {
  static const size_t sizes[] = {2,8388607,8388608};
  static const char first[] = "POST /list-base";
  for (size_t i=0; i<sizeof sizes/sizeof sizes[0]; ++i) {
    char tail[192];
    const size_t a = sizeof first-1;
    int k = snprintf(tail,sizeof tail," HTTP/1.1\r\n" HOST MEDIA
                     "Content-Length: %zu\r\n\r",sizes[i]);
    int fd = connect_local(local.api.port);
    REQUIRE(k > 0 && (size_t)k < sizeof tail);
    segment(fd,first,a,0);
    segment(fd,tail,(size_t)k,a);
    segment(fd,"\n{",2,a+(size_t)k);
    if (sizes[i] > 2) spaces(fd,sizes[i]-2);
    send_bytes(fd,"}",1);
    watch(WATCH_BODY,(uint32_t)sizes[i],NULL);
    offered(fd);
  }
  REQUIRE(offers == 3 && !rejected);
}
