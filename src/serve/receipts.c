#include "serve/receipts.h"
#include "payment_bytes.h"

#define NAMES(a) (a), sizeof(a) / sizeof((a)[0])

typedef struct {
  McpDocument doc;
  char bytes[SERVE_REPLY_CAP];
} TransferReply;

static const McpValue *read_reply(TransferReply *reply,
                                  const ServeExpectedTransfer *want,
                                  unsigned status, McpSpan body) {
  const McpValue *root = &reply->doc.nodes[0], *payer, *ext;
  ServeAddress address;
  uint64_t amount;
  if (status != 200 || !body.data || !body.len || body.len > sizeof reply->bytes ||
      !want || !want->network.data ||
      !(mcp_equal(want->network, "eip155:8453") ||
        mcp_equal(want->network, "eip155:84532")) ||
      !payment_decimal(want->amount, &amount) ||
      !amount || amount > 200000 || amount % 10000) return NULL;
  if (!payment_parse(&reply->doc, reply->bytes, body) ||
      root->kind != MCP_OBJECT) return NULL;
  ext = mcp_get(root, "extensions");
  if (ext && ext->kind != MCP_OBJECT) return NULL;
  payer = mcp_get(root, "payer");
  if (payer && (!payment_hex(payer, address.bytes, sizeof address.bytes) ||
                memcmp(address.bytes, want->payer.bytes, sizeof address.bytes)))
    return NULL;
  return root;
}

/* Accept only definitive transfer refusals. Infrastructure failures and
   unrecognized reasons cannot establish whether a submission was rejected. */
static int denied(const McpValue *reason) {
  return !reason || mcp_is(reason, "insufficient_funds") ||
         mcp_is(reason, "invalid_exact_evm_payload_authorization_valid_after") ||
         mcp_is(reason, "invalid_exact_evm_payload_authorization_valid_before") ||
         mcp_is(reason, "invalid_exact_evm_payload_authorization_value_mismatch") ||
         mcp_is(reason, "invalid_exact_evm_payload_signature") ||
         mcp_is(reason, "invalid_exact_evm_payload_recipient_mismatch") ||
         mcp_is(reason, "invalid_payload");
}

ServeVerified serve_verify_reply(const ServeExpectedTransfer *want, unsigned status,
                                 McpSpan body) {
  static const char *const keys[] = {
    "isValid", "invalidReason", "invalidMessage", "payer", "extensions", "extra"
  };
  TransferReply reply;
  const McpValue *root = read_reply(&reply, want, status, body);
  const McpValue *valid, *reason, *message, *extra;
  if (!payment_object(root, NAMES(keys))) return VERIFY_UNAVAILABLE;
  valid = mcp_get(root, "isValid");
  reason = mcp_get(root, "invalidReason");
  message = mcp_get(root, "invalidMessage");
  extra = mcp_get(root, "extra");
  if (!valid || (message && message->kind != MCP_STRING) ||
      (extra && extra->kind != MCP_OBJECT)) return VERIFY_UNAVAILABLE;
  if (valid->kind == MCP_TRUE && !reason && !message) return VERIFY_PASSED;
  if (valid->kind == MCP_FALSE && denied(reason)) return VERIFY_DENIED;
  return VERIFY_UNAVAILABLE;
}

static ServeSettled disposition(const McpValue *root,
                                const ServeExpectedTransfer *want) {
  static const char *const keys[] = {
    "success", "errorReason", "errorMessage", "payer", "network",
    "transaction", "amount", "extensions"
  };
  const McpValue *ok, *tx, *network, *amount, *reason, *msg;
  if (!payment_object(root, NAMES(keys))) return SETTLE_UNRESOLVED;
  ok = mcp_get(root, "success");
  tx = mcp_get(root, "transaction");
  network = mcp_get(root, "network");
  amount = mcp_get(root, "amount");
  reason = mcp_get(root, "errorReason");
  msg = mcp_get(root, "errorMessage");
  if (!ok || !network || network->kind != MCP_STRING ||
      !payment_same(want->network, network->text) ||
      (amount && (amount->kind != MCP_STRING || !payment_same(want->amount, amount->text))) ||
      (msg && msg->kind != MCP_STRING)) return SETTLE_UNRESOLVED;
  if (ok->kind == MCP_TRUE && !reason && !msg && payment_hex(tx, NULL, 32))
    return SETTLE_CONFIRMED;
  if (ok->kind == MCP_FALSE) {
    if (mcp_is(reason, "settlement_pending") && payment_hex(tx, NULL, 32))
      return SETTLE_PENDING;
    if (mcp_is(tx, "") && denied(reason)) return SETTLE_DENIED;
  }
  return SETTLE_UNRESOLVED;
}

ServeSettled serve_settle_reply(const ServeExpectedTransfer *want, unsigned status,
                                McpSpan body, ServeReceipt *receipt) {
  TransferReply reply;
  const McpValue *root, *reason;
  ServeSettled decision;
  McpWriter writer;
  if (!receipt) return SETTLE_UNRESOLVED;
  *receipt = (ServeReceipt){0};
  root = read_reply(&reply, want, status, body);
  decision = disposition(root, want);
  if (decision == SETTLE_UNRESOLVED) return decision;

  /* Reconstruct the public document from the permitted fields. Retain
     no free-form messages or data under unfamiliar extension names. */
  writer = (McpWriter){receipt->bytes, 0, sizeof receipt->bytes, 0};
  mcp_put(&writer, decision == SETTLE_CONFIRMED ? "{\"success\":true" :
                                                 "{\"success\":false");
  mcp_put(&writer, ",\"transaction\":");
  mcp_quote(&writer, mcp_get(root, "transaction")->text);
  mcp_put(&writer, ",\"network\":");
  mcp_quote(&writer, want->network);
  if (decision == SETTLE_CONFIRMED) {
    if (mcp_get(root, "payer")) {
      mcp_put(&writer, ",\"payer\":");
      payment_put_hex(&writer, want->payer.bytes, sizeof want->payer.bytes);
    }
    if (mcp_get(root, "amount")) {
      mcp_put(&writer, ",\"amount\":");
      mcp_quote(&writer, want->amount);
    }
  } else if ((reason = mcp_get(root, "errorReason")) != NULL) {
    mcp_put(&writer, ",\"errorReason\":");
    mcp_quote(&writer, reason->text);
  }
  mcp_put(&writer, "}");
  if (writer.failed) {
    *receipt = (ServeReceipt){0};
    return SETTLE_UNRESOLVED;
  }
  receipt->len = writer.len;
  return decision;
}
