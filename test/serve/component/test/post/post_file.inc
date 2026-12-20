static int same_file(const struct stat *a, const struct stat *b) {
  return a->st_dev == b->st_dev && a->st_ino == b->st_ino &&
         a->st_mode == b->st_mode && a->st_uid == b->st_uid &&
         a->st_nlink == b->st_nlink && a->st_size == b->st_size &&
         a->st_mtimespec.tv_sec == b->st_mtimespec.tv_sec &&
         a->st_mtimespec.tv_nsec == b->st_mtimespec.tv_nsec &&
         a->st_ctimespec.tv_sec == b->st_ctimespec.tv_sec &&
         a->st_ctimespec.tv_nsec == b->st_ctimespec.tv_nsec;
}

static int single_copy(DIR *dir) {
  int found = 0;
  for (;;) {
    struct dirent *entry;
    errno = 0;
    entry = readdir(dir);
    if (!entry) return !errno && found;
    if (!strcmp(entry->d_name,".") || !strcmp(entry->d_name,"..")) continue;
    if (found || strcmp(entry->d_name,"post.bin")) return 0;
    found = 1;
  }
}

static int read_copy(size_t *size) {
  static const char folder[] = "../proof";
  static const char name[] = "post.bin";
  struct stat before, dir_info, first, current;
  DIR *dir;
  int owner, fd = -1, ok = 0;
  size_t used = 0;
  if (lstat(folder,&before) || !S_ISDIR(before.st_mode) ||
      before.st_uid != geteuid() || (before.st_mode & 07777) != 0700) return 0;
  owner = open(folder,O_DIRECTORY|O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
  if (owner < 3) {
    if (owner >= 0) (void)close(owner);
    return 0;
  }
  dir = fdopendir(owner);
  if (!dir) {
    (void)close(owner);
    return 0;
  }
  owner = dirfd(dir);
  if (owner < 3 || fstat(owner,&dir_info) || !same_file(&before,&dir_info) ||
      !single_copy(dir) || fstatat(owner,name,&first,AT_SYMLINK_NOFOLLOW) ||
      !S_ISREG(first.st_mode) || first.st_uid != geteuid() || first.st_nlink != 1 ||
      (first.st_mode & 07777) != 0600 || first.st_size < HEAD || first.st_size > CAP)
    goto done;
  fd = openat(owner,name,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
  if (fd < 3 || fstat(fd,&current) || !same_file(&first,&current)) goto done;
  for (;;) {
    ssize_t n = read(fd,saved+used,sizeof saved-used);
    if (n < 0 && errno == EINTR) continue;
    if (n < 0 || (size_t)n > CAP-used) goto done;
    if (!n) break;
    used += (size_t)n;
  }
  rewinddir(dir);
  if (used != (size_t)first.st_size || fstat(fd,&current) || !same_file(&first,&current) ||
      fstatat(owner,name,&current,AT_SYMLINK_NOFOLLOW) || !same_file(&first,&current) ||
      !single_copy(dir) || fstat(owner,&current) || !same_file(&before,&current) ||
      lstat(folder,&current) || !same_file(&before,&current)) goto done;
  *size = used;
  ok = 1;
done:
  if (fd >= 0 && close(fd)) ok = 0;
  if (closedir(dir)) ok = 0;
  return ok;
}
