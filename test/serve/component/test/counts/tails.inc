static void bad_tail(const char *bytes, size_t n) {
  fixture(bytes,n);
  expect_refusal(view(file_name));
  exact_file(file_name,bytes,n);
}

static void refusal_tails(void) {
  static const char *bad[] = {
    "\n", "B0 1 direct check received - -\n",
    "B1 0 direct check received - -\n", "B1 01 direct check received - -\n",
    "B1 2 direct check received - -\n", "B1 +1 direct check received - -\n",
    "B1 18446744073709551616 direct check received - -\n",
    "B1 1 direct check received - -\nB1 1 direct check received - -\n",
    "B1 1 direct check received - -\nB1 3 direct check received - -\n",
    "B1 1 direct check received - -\nB1 2 direct check submit 5 2",
    "B1 1 direct check received - -\n\n", "B1 1 direct check received - -\r\n",
    "B1  1 direct check received - -\n", "B1 1 direct check received - - \n",
    "B1 1 direct check received - - secret\n",
    "B1 1 rpc check received - -\n", "B1 1 direct build received - -\n",
    "B1 1 direct check guessed - -\n", "B1 1 direct check received - 1\n",
    "B1 1 direct check received 0 -\n", "B1 1 direct check received 0 1\n",
    "B1 1 modern none control 0 1\n", "B1 1 modern check control - -\n",
    "B1 1 direct check submit 5 2\n",
    "B1 1 direct check confirmed 5 2\n", "B1 1 direct check declined 5 2\n",
    "B1 1 direct check unresolved 5 2\n",
    "B1 1 direct check submit 5 2\nB1 2 direct check confirmed 5 3\n",
    "B1 1 direct check submit 5 2\nB1 2 direct check confirmed 4 2\n",
    "B1 1 direct check submit 5 2\nB1 2 legacy check confirmed 5 2\n",
    "B1 1 direct check submit 5 2\nB1 2 direct fmt confirmed 5 2\n",
    "B1 1 direct check submit 5 2\nB1 2 direct check unresolved 5 2\n",
    "B1 1 direct check submit 5 2\nB1 2 direct check submit 5 2\n",
    "B1 1 direct check submit 5 2\nB1 2 direct check cancelled 5 2\n",
    "B1 1 direct check submit 5 2\nB1 2 direct check confirmed 5 2\nB1 3 direct check confirmed 5 2\n",
    "B1 1 direct check challenge 18446744073709551616 3\n",
    "B1 1 direct check challenge 00 3\n", "B1 1 direct check challenge 8 01\n",
    "B1 1 direct check challenge 8 0\n", "B1 1 direct check challenge 8 21\n",
    "B1 1 direct check challenge 8 4294967297\n"
  };
  static const char embedded[] = "B1 1 direct check received - -\0extra\n";
  char long_line[130];
  size_t i;
  phase = "restart";
  for (i=0; i<ITEMS(bad); ++i) bad_tail(bad[i],strlen(bad[i]));
  bad_tail(embedded,sizeof embedded-1);
  memset(long_line,'x',sizeof long_line);
  long_line[sizeof long_line-1] = '\n';
  bad_tail(long_line,sizeof long_line);
  for (i=1; i<strlen(history[0].image); ++i) bad_tail(history[0].image,i);
  evidence |= 4;
}
