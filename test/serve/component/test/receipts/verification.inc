static void verification(void) {
  static const char *const valid[] = {
    VALID, "{" GOOD "," PAYER "}", "{" CAPS "," GOOD "}",
    "{ \"is\\u0056alid\" : true,\n" PAYER " }",
    "{" GOOD "," META "}", "{" GOOD ",\"extra\":{\"debug\":true}}"
  };
  static const char *const denied[] = {
    "{" FAIL "}", DENY, "{" FAIL "," REASON "," SECRET "}",
    "{" FAIL ",\"invalidReason\":\"insufficient_funds\"," PAYER "}"
  };
  static const char *const absent[] = {
    "", "{", "[]", "{}", "null", VALID DENY, VALID "X",
    "{\"isValid\":\"true\"}", "{\"isValid\":1}", "{\"isValid\":null}",
    "{" GOOD "," GOOD "}", "{" GOOD ",\"is\\u0056alid\":false}",
    "{" GOOD "," REASON "}", "{" GOOD "," SECRET "}", "{" GOOD "," OTHER "}",
    "{" GOOD ",\"payer\":\"0xb1\"}", "{" GOOD ",\"payer\":null}",
    "{" GOOD ",\"invalidReason\":\"\"}", "{" GOOD ",\"extra\":false}",
    "{" GOOD ",\"extensions\":[]}", "{" GOOD "," OK "}",
    "{" FAIL "," OTHER "}", "{" FAIL ",\"invalidReason\":false}",
    "{" FAIL ",\"invalidReason\":\"unexpected_verify_error\"}",
    "{" FAIL ",\"invalidReason\":\"invalid_exact_evm_facilitator_insufficient_balance\"}",
    "{" FAIL ",\"invalidMessage\":42}"
  };
  for (size_t i=0; i<N(valid); ++i)
    checked(200,valid[i],strlen(valid[i]),VERIFY_PASSED);
  for (size_t i=0; i<N(denied); ++i)
    checked(200,denied[i],strlen(denied[i]),VERIFY_DENIED);
  for (size_t i=0; i<N(absent); ++i)
    checked(200,absent[i],strlen(absent[i]),VERIFY_UNAVAILABLE);
  CHECK(verify[VERIFY_PASSED] == 6 && verify[VERIFY_DENIED] == 4 &&
        verify[VERIFY_UNAVAILABLE] == 26);
}
