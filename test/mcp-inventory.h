/* Independent S15 inventory. Check policy details as well as the type,
   origin, line and canonical spelling recovered from the embedded source. */
#ifndef TEST_MCP_INVENTORY_H
#define TEST_MCP_INVENTORY_H

typedef struct {
  const char *name;
  const char *facts[4];
} BaseCase;

static const BaseCase types[] = {
  {"Amount", {"64-bit", "amSucc amZero", "amAdd", "amLe"}},
  {"Height", {"32-bit", "htSucc htZero", "htAdd", "htLe"}},
  {"Window", {"wStart", "wLen", "predecessor", "2^32"}},
  {"Token", {"tkEq", "Nat"}},
  {"Nullifier", {"nfEq", "Nat"}},
  {"Key", {"Pt1", "input"}},
  {"Sig", {"Pt1", "Fr", "input"}},
  {"Commitment", {"Nat", "input"}},
  {"Root", {"Nat", "input"}},
  {"Sealed", {"seal", "REFUSE_FORMER", "REFUSE_CELL", "law-only"}},
  {"Enc", {"Sealed", "REFUSE_FORMER", "REFUSE_CELL"}},
  {"Intent", {"Sealed Amount", "Window", "64-bit", "32-bit"}},
  {"Quote", {"Sealed Amount", "Key", "64-bit"}},
  {"Transfer", {"Token", "Amount", "Key"}},
  {"Fill", {"Intent", "Quote", "Transfer"}},
  {"Outcome", {"settled", "unfilled"}},
  {"Reason", {"badCert", "reused"}},
  {"Verdict", {"accept", "reject", "Reason"}},
  {"Statement", {"smFill", "smAmend"}},
  {"Certificate", {"Statement", "Sigs"}},
  {"Params", {"prFloor", "tMin", "Prices"}},
  {"Members", {"Key", "mbCons"}},
  {"Prices", {"Amount", "pcIn"}},
  {"Book", {"Accts", "Spent"}},
  {"Fe", {"Word", "input"}},
  {"Share", {"Word", "input", "WLL"}},
  {"Amendment", {"govAmend", "Root"}},
  {"Entry", {"enFill", "Intent", "Quote", "REFUSE_BOUND"}},
  {"Log", {"Entry", "govReplay"}},
  {"GovState", {"Params", "Book", "Height"}}
};

static const BaseCase operations[] = {
  {"amLe", {"Amount", "inr unit"}},
  {"amSelect", {"Amount", "first"}},
  {"amMax", {"Amount", "larger"}},
  {"amMin", {"Amount", "smaller"}},
  {"amAdd", {"128-bit", "fully", "REFUSE_BOUND"}},
  {"amScale", {"Height", "Amount", "128-bit", "fully"}},
  {"htLe", {"Height", "inr unit"}},
  {"htSelect", {"Height", "first"}},
  {"htAdd", {"128-bit", "fully", "REFUSE_BOUND"}},
  {"htScale", {"128-bit", "fully", "REFUSE_BOUND"}},
  {"wStart", {"Window", "Height"}},
  {"wLen", {"predecessor", "fully", "2^32"}},
  {"wClamp", {"wStart", "wLen", "fully"}},
  {"tkEq", {"Token", "inr unit"}},
  {"nfEq", {"Nullifier", "inr unit"}},
  {"encBind", {"Sealed", "REFUSE_FORMER", "REFUSE_CELL"}},
  {"encMap", {"Sealed", "REFUSE_FORMER", "REFUSE_CELL"}},
  {"encMap2", {"encBind", "encMap", "direct"}},
  {"open", {"Path", "Trunc1", "REFUSE_OPEN", "REFUSE_LAW"}},
  {"decayTest", {"2^32", "2^33", "fully", "64-bit"}},
  {"decayAt", {"quote", "minOut", "fully", "Sum Unit Unit"}},
  {"cross", {"Sealed", "Sum Unit Unit", "fully"}},
  {"certOpen", {"Certificate", "Statement", "badCert", "Verdict"}},
  {"settle", {"fully", "Fe", "Share", "Verdict"}},
  {"govAmend", {"quorum", "tMin", "Prices"}},
  {"govReplay", {"Log", "GovState"}}
};

static const struct {
  const char *group;
  const char *names[11];
} laws[] = {
  {"enc", {"open", "openSeal", "openBind", "openMap2"}},
  {"verdict", {"vdOk", "vdBad"}},
  {"swap", {"s2Cross", "s5Fill", "s1Accept", "s1Unfilled", "s1Expired",
            "s1BadPair", "s1BadProof", "s1BadCert", "s1BadShare", "s1BelowFloor", "s3Quote"}},
  {"nullifier", {"n1Reused", "n1Replay"}},
  {"governance", {"g1Go", "g1Fix", "g2Cur", "g2Same", "g3Floor"}}
};

/* PLAN section 6, including the later settlement and replay statements. */
static const struct {
  const char *name, *bucket, *topic;
  const char *links[8];
} obligations[] = {
  {"S1", "DISCHARGED", "unfilled",
   {"s1Accept", "s1Unfilled", "s1Expired", "s1BadPair", "s1BadProof",
    "s1BadCert", "s1BadShare", "s1BelowFloor"}},
  {"S2", "DISCHARGED", "decayAt", {"openMap2", "s2Cross"}},
  {"S3", "DISCHARGED", "solver", {"s3Quote"}},
  {"S5", "DISCHARGED", "legs", {"s5Fill"}},
  {"G1", "DISCHARGED", "amendment", {"g1Go", "g1Fix"}},
  {"G2", "DISCHARGED", "height", {"g2Cur", "g2Same"}},
  {"G3", "DISCHARGED", "tMin", {"g3Floor"}},
  {"N1", "DISCHARGED", "reused", {"n1Reused", "n1Replay"}},
  {"G4", "ASSUMED", "unforgeability", {NULL}},
  {"Z1", "ASSUMED", "TFHE share", {NULL}},
  {"M1", "ASSUMED", "abort", {NULL}},
  {"M3", "ASSUMED", "uniform", {NULL}},
  {"S6", "AT TARGET", "T3 and T4", {NULL}},
  {"S4", "EXTERNAL", "indistinguishability", {NULL}},
  {"M2", "EXTERNAL", "authenticated", {NULL}}
};

#endif
