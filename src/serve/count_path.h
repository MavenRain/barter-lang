/* Private helpers for counts.c. Walk every component by descriptor.
   A new walk before and after each write must still name the locked file. */
static int private_file(const struct stat *s) {
  return S_ISREG(s->st_mode) && s->st_uid == geteuid() &&
         (s->st_mode & 07777) == 0600 && s->st_nlink == 1 && s->st_size >= 0;
}

static int same_file(const struct stat *a, const struct stat *b) {
  return a->st_dev == b->st_dev && a->st_ino == b->st_ino &&
         a->st_size == b->st_size && private_file(a) && private_file(b);
}

static int local_file(int fd, struct stat *info) {
  struct statfs fs;
  return !fstat(fd, info) && private_file(info) &&
         !fstatfs(fd, &fs) && (fs.f_flags & MNT_LOCAL) && !(fs.f_flags & MNT_RDONLY);
}

static int count_path(CountLog *book, McpSpan supplied) {
  size_t i, start = 1;
  if (!supplied.data || supplied.len < 2 || supplied.len >= sizeof book->path ||
      supplied.data[0] != '/') return 0;
  for (i = 1; i <= supplied.len; ++i) {
    if (i < supplied.len && !supplied.data[i]) return 0;
    if (i == supplied.len || supplied.data[i] == '/') {
      size_t n = i - start;
      if (!n || (n == 1 && supplied.data[start] == '.') ||
          (n == 2 && !memcmp(supplied.data + start, "..", 2))) return 0;
      start = i + 1;
    }
  }
  memcpy(book->path, supplied.data, supplied.len);
  book->path[supplied.len] = 0;
  return 1;
}

/* The lock follows the inode. Anyone able to replace an ancestor could
   make a different file appear at the same path on the next startup. */
static int trusted_directory(int fd) {
  struct stat st;
  return !fstat(fd, &st) && S_ISDIR(st.st_mode) &&
         (st.st_uid == 0 || st.st_uid == geteuid()) &&
         !(st.st_mode & (S_IWGRP | S_IWOTH));
}

static int count_parent(const CountLog *book, const char **leaf) {
  int flags = O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC;
  const char *cursor = book->path + 1, *slash;
  int dir = open("/", flags);
  while (dir >= 0) {
    char part[sizeof book->path];
    size_t n;
    int next;
    if (!trusted_directory(dir)) {
      (void)close(dir);
      return -1;
    }
    slash = strchr(cursor, '/');
    if (!slash) {
      *leaf = cursor;
      return dir;
    }
    n = (size_t)(slash - cursor);
    memcpy(part, cursor, n);
    part[n] = 0;
    next = openat(dir, part, flags);
    if (close(dir)) {
      if (next >= 0) (void)close(next);
      return -1;
    }
    dir = next;
    cursor = slash + 1;
  }
  return -1;
}

static int count_destination(CountLog *book) {
  struct stat path, file;
  const char *leaf;
  int dir = count_parent(book, &leaf);
  int fd = -1;
  if (dir < 0) return 0;
  if (!fstatat(dir, leaf, &path, AT_SYMLINK_NOFOLLOW) && private_file(&path))
    fd = openat(dir, leaf, O_RDWR | O_APPEND | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
  if (close(dir) || fd < 0 || !local_file(fd, &file) || !same_file(&file, &path) ||
      flock(fd, LOCK_EX | LOCK_NB)) {
    if (fd >= 0) (void)close(fd);
    return 0;
  }
  book->fd = fd;
  return 1;
}

static int count_identity(const CountLog *book, uint64_t expected) {
  struct stat path, file;
  const char *leaf;
  int dir, ok;
  if (!local_file(book->fd, &file) || (uint64_t)file.st_size != expected) return 0;
  dir = count_parent(book, &leaf);
  if (dir < 0) return 0;
  ok = !fstatat(dir, leaf, &path, AT_SYMLINK_NOFOLLOW) && same_file(&file, &path);
  return !close(dir) && ok;
}
