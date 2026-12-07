/* The ABI pin of the module entry and the word layout of its slot image.
 *
 * The values agree with `langc --kit abi domain/t1.lang`, with the type
 * families of domain/domain.lang and with docs/host/README.md. A change of
 * a family changes the ABI line; the log reader then refuses each old log. */
#ifndef BARTER_LAYOUT_H
#define BARTER_LAYOUT_H

/* The entry and its ABI line, as `langc --kit abi` prints it. */
#define LAYOUT_ENTRY_NAME "govStepT1"
#define LAYOUT_ABI_LINE "govStepT1 slot 31558 out 2 err 1"

enum {
  /* Slot image: 31558 words from byte 192. Byte = 192 + 8 * word. */
  LAYOUT_SLOT_WORDS = 31558,
  LAYOUT_SLOT_END_BYTE = 252656,

  /* Out words at byte 0. Status 0: soNext, soPaid. Status 2: the Reason
   * tag in word 0. */
  LAYOUT_OUT_BYTE = 0,
  LAYOUT_OUT_WORDS = 2,

  /* Params: prMembers 0, prT 257, prQuorum 258, prPairs 259, prPrices 2308
   * (pcLow, pcBuild, pcExport). */
  LAYOUT_PARAMS_WORDS = 2311,
  LAYOUT_PR_T = 257,
  LAYOUT_PR_QUORUM = 258,
  LAYOUT_PR_PAIRS = 259,
  LAYOUT_PR_PRICES = 2308,
  LAYOUT_PRICE_COUNT = 3,

  /* GovState image: word offsets. Each list is a count word, then
   * LAYOUT_BOOK_CAP cells; cell 0 is the head of the list. */
  LAYOUT_GS_BYTE = 192,
  LAYOUT_GS_WORDS = 25105,
  LAYOUT_SS_CUR = 0,
  LAYOUT_SS_NEXT = 2311,
  LAYOUT_SS_AT = 4622,
  LAYOUT_ACCTS = 4623,
  LAYOUT_SPENT = 24080,
  LAYOUT_BOOK_CAP = 1024,

  /* Acct cell: key, token, credit, debit. */
  LAYOUT_KEY_WORDS = 16,
  LAYOUT_ACCT_WORDS = 19,
  LAYOUT_ACCT_KEY = 0,
  LAYOUT_ACCT_TOKEN = 16,
  LAYOUT_ACCT_CREDIT = 17,
  LAYOUT_ACCT_DEBIT = 18,

  /* Entry image: the tag word, then the payload. */
  LAYOUT_ENTRY_BYTE = 201032,
  LAYOUT_ENTRY_WORDS = 6453,
  LAYOUT_PAYLOAD_WORDS = 6452,
  LAYOUT_TAG_FILL = 0,
  LAYOUT_TAG_AMEND = 1,
  LAYOUT_TAG_DEPOSIT = 2,
  LAYOUT_TAG_WITHDRAW = 3,
  LAYOUT_TAG_COUNT = 4,

  /* Payload word of the height for each tag. */
  LAYOUT_FILL_H = 728,
  LAYOUT_AMEND_H = 2973,
  LAYOUT_DEPOSIT_H = 18,
  LAYOUT_WITHDRAW_H = 679,

  /* fill payload: Intent 0, Quote 50, Cert 67, h 728, Share 729. */
  LAYOUT_IT_IN_TOK = 0,
  LAYOUT_IT_OUT_TOK = 1,
  LAYOUT_IT_AMT_IN = 2,
  LAYOUT_IT_NF = 9,
  LAYOUT_IT_OWNER = 10,
  LAYOUT_QT_OUT = 50,
  LAYOUT_QT_SOLVER = 51,

  /* deposit and withdraw payload: Key, Token, Amount. */
  LAYOUT_MOVE_KEY = 0,
  LAYOUT_MOVE_TOKEN = 16,
  LAYOUT_MOVE_AMOUNT = 17,

  LAYOUT_REASON_COUNT = 10
};

/* The constructors of `family Reason`, in tag sequence. */
#define LAYOUT_REASON_NAMES \
  {"badProof", "badShare", "expired", "reused", "badPair", \
   "belowFloor", "badCert", "belowTMin", "badPrice", "noFunds"}

/* The offsets must agree with each other and with the ABI line. */
typedef char layout_offsets_agree[
    (LAYOUT_SS_NEXT == LAYOUT_SS_CUR + LAYOUT_PARAMS_WORDS &&
     LAYOUT_SS_AT == LAYOUT_SS_NEXT + LAYOUT_PARAMS_WORDS &&
     LAYOUT_ACCTS == LAYOUT_SS_AT + 1 &&
     LAYOUT_SPENT == LAYOUT_ACCTS + 1 + LAYOUT_BOOK_CAP * LAYOUT_ACCT_WORDS &&
     LAYOUT_GS_WORDS == LAYOUT_SPENT + 1 + LAYOUT_BOOK_CAP &&
     LAYOUT_ENTRY_BYTE == LAYOUT_GS_BYTE + 8 * LAYOUT_GS_WORDS &&
     LAYOUT_ENTRY_WORDS == 1 + LAYOUT_PAYLOAD_WORDS &&
     LAYOUT_SLOT_WORDS == LAYOUT_GS_WORDS + LAYOUT_ENTRY_WORDS &&
     LAYOUT_SLOT_END_BYTE == LAYOUT_GS_BYTE + 8 * LAYOUT_SLOT_WORDS &&
     LAYOUT_PR_PRICES + LAYOUT_PRICE_COUNT == LAYOUT_PARAMS_WORDS &&
     LAYOUT_ACCT_DEBIT + 1 == LAYOUT_ACCT_WORDS)
        ? 1 : -1];

#endif
