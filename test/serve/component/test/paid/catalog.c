#include "catalog.h"
#include <string.h>

/* Independent wire expectation. The names and heads below were checked
   against the domain declarations, including kind, order and argument
   order. No catalog, formatter, parser or compiler data linked here. */
#define TITLE(name, line, head) \
  "{\"name\":\"" #name "\",\"line\":" #line ",\"signature\":\"" head \
  "\",\"restrictions\":[\""
#define MORE "\",\""
#define GUARD(tag) "\"],\"protectedRead\":" tag "}"
#define NUMBER GUARD("\"REFUSE_DIV\"")
#define IDENTITY GUARD("\"REFUSE_UNSEAL\"")
#define PUBLIC GUARD("null")
#define FUNCTION "\"],\"lawOnly\":false}"
#define LAW "\"],\"lawOnly\":true}"
#define FAMILY(name, line) TITLE(name, line, "family " #name)
#define OP(name, line, args) TITLE(name, line, "def " #name " : " args)

#define READING \
  "Direct elimination, folding or projection has kernel cause REFUSE_READ."
#define CELL_TYPES \
  "Use Amount, Height, Token or Sum Unit Unit. Other direct type arguments " \
  "give REFUSE_FORMER (REFUSE_CELL)."
#define INTERMEDIATE \
  "Apply fully in runtime code. A partial application or a result beyond " \
  "the 128-bit intermediate limit gives REFUSE_BOUND."
#define INPUTS \
  "Apply fully in runtime code. Arguments and bounded record fields must " \
  "fit their input widths (REFUSE_BOUND)."

static const char *const types[] = {
  FAMILY(Amount, 312) READING MORE
    "Use amLe for comparison. Amount inputs are 64-bit with 128-bit intermediates." MORE
    "Use amSucc only on closed literals, as in amSucc amZero for one. Use amAdd with a variable." NUMBER,
  FAMILY(Height, 313) READING MORE
    "Use htLe for comparison. Height inputs are 32-bit with 128-bit intermediates." MORE
    "Use htSucc only on closed literals, as in htSucc htZero for one. Use htAdd with a variable." NUMBER,
  FAMILY(Window, 465) READING MORE
    "Construct window with a 32-bit start and a 32-bit length predecessor. Length is positive and at most 2^32." MORE
    "Use wStart and wLen to read a window." NUMBER,
  FAMILY(Token, 1503) READING MORE
    "Use tkEq on Token inputs. The token constructor takes an internal Nat identifier." IDENTITY,
  FAMILY(Nullifier, 1508) READING MORE
    "Use nfEq on Nullifier inputs. The nullifier constructor takes an internal Nat identifier." IDENTITY,
  FAMILY(Key, 1518) READING MORE
    "Pass a Key input. The key constructor wraps a Pt1 point." IDENTITY,
  FAMILY(Sig, 1519) READING MORE
    "Pass a Sig input. The sig constructor takes a Pt1 point and an Fr scalar." IDENTITY,
  FAMILY(Commitment, 1520) READING MORE
    "Pass a Commitment input. The commitment constructor takes an internal Nat identifier." IDENTITY,
  FAMILY(Root, 1521) READING MORE
    "Pass a Root input. The root constructor takes an internal Nat identifier." IDENTITY,
  TITLE(Sealed, 285, "sealed family Sealed (A : Type 0)") CELL_TYPES MORE
    "The same parameter rule applies to seal. Elimination, folding and projection are law-only." PUBLIC,
  TITLE(Enc, 286, "def Enc : Type 0 -> Type 0")
    "Enc A is an alias for Sealed A." MORE CELL_TYPES PUBLIC,
  FAMILY(Intent, 1529)
    "Keep itAmtIn and itMinOut as Sealed Amount and itDecoy as Sealed Height." MORE
    "Use 64-bit Amount and 32-bit Height inputs, including sealed fields and both Window components." PUBLIC,
  FAMILY(Quote, 1530)
    "Supply a Sealed Amount with a 64-bit input and the solver Key. Keep qtOut sealed." PUBLIC,
  FAMILY(Transfer, 1531)
    "Supply the Token, Amount and both Key values in source then destination order." PUBLIC,
  FAMILY(Fill, 1532)
    "A Fill carries the Intent, Quote, both Transfer legs and the fill Height." PUBLIC,
  FAMILY(Outcome, 1850)
    "Handle settled with both transfers and unfilled with no transfers. Rejection belongs to Verdict." PUBLIC,
  FAMILY(Reason, 1536)
    "Use a declared rejection reason such as badCert or reused. A Reason carries no accepted value." PUBLIC,
  TITLE(Verdict, 1539, "family Verdict (A : Type 0)")
    "Supply the result type. Handle accept with a value and reject with a Reason." PUBLIC,
  FAMILY(Statement, 1974)
    "Match the signed statement and height using smFill, smAmend or smWithdraw." PUBLIC,
  FAMILY(Certificate, 1976)
    "A Certificate pairs a Statement with Sigs. Construction alone does not verify signatures." PUBLIC,
  FAMILY(Params, 1968)
    "Supply prFloor for tMin <= prT and prRange for pcIn on Prices. Invalid closed proofs can give REFUSE_FLOOR." PUBLIC,
  FAMILY(Members, 1935)
    "Use mbNil or mbCons with a Key and the remaining Members. The threshold belongs to Params." PUBLIC,
  FAMILY(Prices, 1942)
    "Supply the low, build and export prices as Amount values. Params requires the pcIn range proof." PUBLIC,
  FAMILY(Book, 2083)
    "Supply both Accts and Spent. Settlement checks the nullifier against this Book." PUBLIC,
  FAMILY(Fe, 488)
    "Pass an Fe input. The eight Word fields use the internal prelude and cannot be written as guest Word literals." PUBLIC,
  FAMILY(Share, 2071)
    "Pass a Share input. Its Word count and WLL public inputs and proof use the internal Word prelude." PUBLIC,
  FAMILY(Amendment, 2068)
    "Supply the proposed parameters and Root digest. govAmend checks the proposal and builds its proof fields." PUBLIC,
  FAMILY(Entry, 2075)
    "Include the height. enFill takes Intent, Quote, Certificate, Height and Share." MORE
    "Bounded fields are checked at construction in runtime code (REFUSE_BOUND)." PUBLIC,
  FAMILY(Log, 2076)
    "Use lgNil or lgCons with an Entry and a Log. Preserve order for govReplay." PUBLIC,
  FAMILY(GovState, 2088)
    "Keep the current and next Params, activation Height and Book distinct. Same-height fills use the current Params." PUBLIC
};

static const char *const operations[] = {
  OP(amLe, 314, "Amount -> Amount -> Sum Unit Unit")
    "Compare Amount values. A result of inr unit means the first is at most the second." FUNCTION,
  OP(amSelect, 319, "(A : Type 0) -> Amount -> Amount -> A -> A -> A")
    "Supply the result type. Choose the first branch when the first Amount is at most the second." FUNCTION,
  OP(amMax, 324, "Amount -> Amount -> Amount")
    "Return the larger Amount. The bound uses the larger input bound." FUNCTION,
  OP(amMin, 329, "Amount -> Amount -> Amount")
    "Return the smaller Amount. The bound still uses the larger input bound." FUNCTION,
  OP(amAdd, 336, "Amount -> Amount -> Amount") INTERMEDIATE MORE
    "Use this for addition to a variable Amount." FUNCTION,
  OP(amScale, 338, "Height -> Amount -> Amount") INTERMEDIATE MORE
    "Pass the public Height scalar first, then the Amount." FUNCTION,
  OP(htLe, 438, "Height -> Height -> Sum Unit Unit")
    "Compare Height values. A result of inr unit means the first is at most the second." FUNCTION,
  OP(htSelect, 443, "(A : Type 0) -> Height -> Height -> A -> A -> A")
    "Supply the result type. Choose the first branch when the first Height is at most the second." FUNCTION,
  OP(htAdd, 448, "Height -> Height -> Height") INTERMEDIATE MORE
    "Use this for addition to a variable Height." FUNCTION,
  OP(htScale, 450, "Height -> Height -> Height") INTERMEDIATE MORE
    "Pass the Height scalar first, then the Height to scale." FUNCTION,
  OP(wStart, 466, "Window -> Height")
    "Read the start Height of a Window through this operation." FUNCTION,
  OP(wLen, 468, "Window -> Height") INTERMEDIATE MORE
    "Returns the stored predecessor plus one. A Window input has length at most 2^32." FUNCTION,
  OP(wClamp, 1875, "Window -> Height -> Height") INPUTS MORE
    "Clamp the height from wStart through wStart plus wLen, inclusive." FUNCTION,
  OP(tkEq, 1504, "Token -> Token -> Sum Unit Unit")
    "Compare Token inputs. Equal tokens give inr unit." FUNCTION,
  OP(nfEq, 1509, "Nullifier -> Nullifier -> Sum Unit Unit")
    "Compare Nullifier inputs. Equal nullifiers give inr unit." FUNCTION,
  OP(encBind, 287, "(A : Type 0) -> (B : Type 0) -> Sealed A -> (A -> Sealed B) -> Sealed B")
    CELL_TYPES MORE "Supply both types and a function that returns a Sealed value." FUNCTION,
  OP(encMap, 290, "(A : Type 0) -> (B : Type 0) -> (A -> B) -> Sealed A -> Sealed B")
    CELL_TYPES MORE "Supply both types. The mapped result stays Sealed." FUNCTION,
  OP(encMap2, 1871, "(A : Type 0) -> (B : Type 0) -> (C : Type 0) -> (A -> B -> C) -> Sealed A -> Sealed B -> Sealed C")
    "Supply three types and a binary function. This combines encBind and encMap on two sealed inputs." MORE
    "The direct type-argument check covers Sealed, seal, Enc, encBind and encMap. It does not inspect encMap2 as a head." FUNCTION,
  TITLE(open, 293, "law def open : (A : Type 0) -> Sealed A -> A")
    "Law-only helper. Use a proof codomain such as Path or Trunc1. Runtime opening gives REFUSE_OPEN (REFUSE_LAW)." MORE
    "Guest declarations use def. Looking up open does not discharge a law." LAW,
  OP(decayTest, 1887, "Height -> Height -> Height -> Amount -> Amount -> Amount -> Sum Unit Unit") INPUTS MORE
    "Pass length at most 2^32, 32-bit start and clamped height below 2^33, then 64-bit output, startOut and minOut." MORE
    "The affine comparison uses 128-bit intermediates." FUNCTION,
  OP(decayAt, 1893, "Intent -> Height -> Amount -> Amount -> Sum Unit Unit") INPUTS MORE
    "Pass Intent, Height, then the clear quote output and minOut as two Amount values. Returns Sum Unit Unit." FUNCTION,
  OP(cross, 1898, "Intent -> Quote -> Height -> Sealed (Sum Unit Unit)") INPUTS MORE
    "The quote output and minimum stay sealed. The result is Sealed (Sum Unit Unit)." FUNCTION,
  OP(certOpen, 2062, "(A : Type 0) -> Params -> Certificate -> Statement -> Sealed A -> Verdict A")
    "Pass the type, Params, Certificate, Statement and sealed input. Handle the Verdict, including badCert for a failed threshold check." FUNCTION,
  OP(settle, 3147, "Params -> Book -> Intent -> Quote -> Certificate -> Height -> Fe -> Share -> Verdict Outcome") INPUTS MORE
    "Pass Params, Book, Intent, Quote, Certificate, Height, Fe and Share. Handle a Verdict of Outcome, including accepted unfilled." FUNCTION,
  OP(govAmend, 2142, "Params -> Amendment -> Certificate -> Height -> Verdict Params")
    "Checks the quorum certificate, tMin floor and Prices range. Handle the Verdict before using the new Params." FUNCTION,
  OP(govReplay, 3394, "Params -> Log -> Verdict GovState")
    "Supply initial Params and an ordered Log. Handle rejection before using the resulting GovState." FUNCTION
};

static int put(char *dst, size_t size, size_t *used, const char *s) {
  size_t n = strlen(s);
  if (*used >= size || n >= size - *used) return 0;
  memcpy(dst + *used, s, n);
  *used += n;
  return 1;
}

static int items(char *dst, size_t size, size_t *used,
                 const char *const *rows, size_t count) {
  for (size_t i = 0; i < count; ++i) {
    if (i && !put(dst, size, used, ",")) return 0;
    if (!put(dst, size, used, rows[i])) return 0;
  }
  return 1;
}

size_t paid_catalog(char *dst, size_t size) {
  size_t n = 0;
  if (!dst || sizeof types / sizeof *types != 30 ||
      sizeof operations / sizeof *operations != 26 ||
      !put(dst, size, &n, "{\"types\":[") ||
      !items(dst, size, &n, types, 30) ||
      !put(dst, size, &n, "],\"operations\":[") ||
      !items(dst, size, &n, operations, 26) ||
      !put(dst, size, &n, "]}")) return 0;
  dst[n] = '\0';
  return n;
}
