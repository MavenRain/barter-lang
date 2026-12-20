static void resolve(unsigned i, const ServeCandidateRows *a, const ServeReviewedRows *b,
                    ServeConfigReason expected_reason) {
  struct {
    unsigned char before[32];
    ServeConfig result;
    unsigned char after[32];
  } box;
  memset(&box,0xa5,sizeof box);
  ServeArgumentResult got = serve_arguments(NWORDS,words,a,b,&modes[i],&box.result);
  REQUIRE(got.route == SERVE_ARGS_SELECTED && got.config.reason == expected_reason);
  for (size_t j=0;j<sizeof box.before;++j)
    REQUIRE(box.before[j] == 0xa5 && box.after[j] == 0xa5);
  if (expected_reason == SERVE_CFG_OK) {
    REQUIRE(got.config.field == SERVE_NO_FIELD);
    check_config(&box.result,i,i ? local : remote);
    ++valid;
  } else {
    REQUIRE(got.config.field == SERVE_PROFILE);
    zeros(&box.result,sizeof box.result);
  }
}

static void mutate(unsigned i, unsigned side) {
  ServeCandidateRows a = *candidates;
  ServeReviewedRows b = *reviews;
  const ServeProfileReference **rows = side ? b.row : a.row;
  ServeProfileReference other = *lookup(rows,i);
  unsigned index = same(rows[0]->network,networks[i]) ? 0 : 1;
  rows[index] = &other;
  McpSpan *values[] = {&other.network,&other.token.asset,&other.token.domain_name,
                       &other.token.domain_version};
  for (size_t field=0;field<COUNT(values);++field) {
    McpSpan original = *values[field];
    char bytes[20];
    REQUIRE(original.len<=sizeof bytes);
    memcpy(bytes,original.data,original.len);
    values[field]->data = bytes;
    for (size_t j=0;j<original.len;++j) {
      bytes[j] = field == 1 ? (char)((unsigned char)bytes[j]^1u) :
                 bytes[j] == 'x' ? 'y' : 'x';
      resolve(i,&a,&b,field ? SERVE_CFG_POLICY : SERVE_CFG_MISSING);
      bytes[j] = original.data[j];
      ++changed;
    }
    *values[field] = original;
  }
  ++other.token.decimals;
  resolve(i,&a,&b,SERVE_CFG_RANGE);
  ++changed;
  --other.token.decimals;

  rows[1-index] = rows[index];
  resolve(i,&a,&b,SERVE_CFG_DUPLICATE);
  ++controls;
  if (side) b.count = 0;
  else a.count = 0;
  resolve(i,&a,&b,SERVE_CFG_MISSING);
  ++controls;
}

static void exercise(unsigned i) {
  strcpy(selector,networks[i]);
  words[13] = i ? local : remote;
  resolve(i,candidates,reviews,SERVE_CFG_OK);
  mutate(i,0);
  mutate(i,1);
  const ServeCandidateRows alias = {2,{reviews->row[0],reviews->row[1]}};
  resolve(i,&alias,reviews,SERVE_CFG_POLICY);
  ++controls;
}
