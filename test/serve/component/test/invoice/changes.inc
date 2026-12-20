typedef struct { const char *was, *now; } Change;
#define KEY(s) "\"" s "\":"
#define BAD_KEY(s) {KEY(s), KEY("not_" s)}
#define ALT(s, a, b) {KEY(s) a, KEY(s) b}
#define DUP(s, escaped) {KEY(s), KEY(escaped) "false," KEY(s)}
#define SWAP(s, a, b) ALT(s, "\"" a "\"", "\"" b "\"")
#define ASSET "0x036CbD53842c5426634e7929541eC2318f3dCF7e"

static const Change wrong[] = {
  BAD_KEY("x402Version"), BAD_KEY("accepted"), BAD_KEY("payload"),
  BAD_KEY("extensions"), BAD_KEY("barter-price"), BAD_KEY("info"),
  BAD_KEY("schema"), BAD_KEY("scheme"), BAD_KEY("network"), BAD_KEY("amount"),
  BAD_KEY("asset"), BAD_KEY("payTo"), BAD_KEY("maxTimeoutSeconds"),
  BAD_KEY("extra"), BAD_KEY("name"), BAD_KEY("version"), BAD_KEY("signature"),
  BAD_KEY("authorization"), BAD_KEY("from"), BAD_KEY("to"), BAD_KEY("nonce"),
  BAD_KEY("value"), BAD_KEY("validAfter"), BAD_KEY("validBefore"),
  DUP("x402Version", "x402\\u0056ersion"), DUP("payload", "paylo\\u0061d"),
  DUP("network", "networ\\u006b"), DUP("nonce", "n\\u006fnce"),
  DUP("scheme", "scheme"), DUP("schema", "schema"), DUP("url", "\\u0075rl"),
  DUP("paymentFlow", "paymentFlow"), DUP("barter-price", "barter\\u002dprice"),
  BAD_KEY("url"), BAD_KEY("properties"), BAD_KEY("required"),
  BAD_KEY("additionalProperties")
};

static const Change shapes[] = {
  ALT("x402Version", "2", "1"), ALT("x402Version", "2", "\"2\""),
  ALT("x402Version", "2", "2.0"), ALT("x402Version", "2", "2e0"),
  ALT("x402Version", "2", "null"), ALT("x402Version", "2", "true"),
  ALT("x402Version", "2", "{}"), ALT("x402Version", "2", "[]"),
  ALT("x402Version", "2", "2,\"source\":\"S16-DoNotForward\""),
  ALT("resource", "{", "{\"secret\":null,"),
  ALT("accepted", "{", "{\"maxAmountRequired\":\"10000\","),
  ALT("extra", "{", "{\"transfer\":\"other\","),
  ALT("payload", "{", "{\"permit\":{},"),
  ALT("authorization", "{", "{\"sessionId\":\"never\","),
  ALT("extensions", "{", "{\"other\":{},"),
  ALT("info", "{", "{\"injected\":1,"),
  ALT("schema", "{", "{\"$ref\":\"https://invalid.invalid/x\","),
  ALT("maxTimeoutSeconds", "60", "0"), ALT("maxTimeoutSeconds", "60", "-1"),
  ALT("maxTimeoutSeconds", "60", "4294967296"),
  ALT("maxTimeoutSeconds", "60", "60.0"), ALT("maxTimeoutSeconds", "60", "\"60\""),
  ALT("amount", "\"10000\"", "10000"), ALT("value", "\"10000\"", "10000"),
  SWAP("amount", "10000", "010000"), SWAP("amount", "10000", "20000"),
  SWAP("amount", "10000", "10000.0"), SWAP("amount", "10000", "1e4"),
  SWAP("amount", "10000", "+10000"), SWAP("amount", "10000", " 10000"),
  SWAP("value", "10000", "10001"), SWAP("value", "10000", "10000\\u0000"),
  SWAP("value", "10000", "1e4"), SWAP("value", "10000", "010000"),
  SWAP("value", "10000", "18446744073709551616"),
  SWAP("scheme", "exact", ""), ALT("scheme", "\"exact\"", "null"),
  SWAP("network", "eip155:84532", "base-sepolia"),
  SWAP("network", "eip155:84532", "eip155:84532\\u0000"),
  SWAP("version", "2", ""), ALT("version", "\"2\"", "2"),
  SWAP("name", "USDC", ""), ALT("name", "\"USDC\"", "[]"),
  SWAP("assetTransferMethod", "eip3009", ""), SWAP("paymentFlow", "authorization", ""),
  ALT("assetTransferMethod", "\"eip3009\"", "null"),
  ALT("paymentFlow", "\"authorization\"", "[]"),
  ALT("url", "\"https://author.invalid/check\"", "null"),
  SWAP("url", "https://author.invalid/check", ""),
  SWAP("asset", ASSET, "0x036CbD53842c5426634e7929541eC2318f3dCF7"),
  SWAP("asset", ASSET, "0x036CbD53842c5426634e7929541eC2318f3dCF7g"),
  SWAP("asset", ASSET, "0x0000000000000000000000000000000000000000"),
  SWAP("asset", ASSET, "036CbD53842c5426634e7929541eC2318f3dCF7e"),
  ALT("payTo", "\"0xd2", "\"0xd3"), ALT("from", "\"0xb1", "\"0xz1"),
  ALT("from", "\"0xb1", "\"0xb"), ALT("to", "\"0xd2", "\"0xd3"),
  ALT("to", "\"0xd2", "\"0xd200"), ALT("nonce", "\"0x53", "\"0x5"),
  ALT("nonce", "\"0x53", "\"0x530"), ALT("nonce", "\"0x53", "\"0xg3"),
  ALT("signature", "\"0x00", "\"0x0"), ALT("signature", "\"0x00", "\"0x000"),
  ALT("signature", "\"0x00", "\"0xGG"),
  ALT("validAfter", "\"995\"", "995"), SWAP("validAfter", "995", "0995"),
  SWAP("validBefore", "1050", "0x41a"), SWAP("validBefore", "1050", "-1050"),
  SWAP("validBefore", "1050", "18446744073709551616"),
  SWAP("validAfter", "995", "18446744073709551616"),
  SWAP("validBefore", "1050", "995"), SWAP("validBefore", "1050", "994")
};

static const Change context[] = {
  ALT("height", "\"3\"", "3"), SWAP("height", "3", "03"),
  SWAP("height", "3", "3e0"), SWAP("height", "3", "3.0"),
  SWAP("height", "3", "-0"), SWAP("height", "3", "+3"),
  SWAP("height", "3", "18446744073709551616"),
  ALT("cents", "1", "\"1\""), ALT("cents", "1", "1.0"), ALT("cents", "1", "1e0"),
  ALT("cents", "1", "0"), ALT("cents", "1", "21"), ALT("cents", "1", "2"),
  SWAP("tool", "check", "CHECK"), SWAP("tool", "check", "serve"),
  ALT("tool", "\"check\"", "null"),
  ALT("height", "\"3\"", "\"3\",\"\\u0068eight\":\"3\""),
  ALT("cents", "1", "1,\"cents\":1"), ALT("tool", "\"check\"", "\"check\",\"tool\":\"fmt\""),
  ALT("maxLength", "20", "21"), ALT("minimum", "1", "0"), ALT("maximum", "20", "21"),
  ALT("additionalProperties", "false", "true"),
  SWAP("pattern", "^(0|[1-9][0-9]{0,19})$", ".*"),
  {KEY("required") "[\"height\",\"cents\",\"tool\"]", KEY("required") "[\"height\",\"cents\"]"},
  {"\"list-base\",\"show-law\"]", "\"list-base\",\"check\"]"},
  {"\"type\":\"integer\"", "\"type\":\"number\""}
};

static const Change stale[] = {
  SWAP("network", "eip155:84532", "eip155:8453"),
  SWAP("asset", ASSET, "0x036CbD53842c5426634e7929541eC2318f3dCF7f"),
  SWAP("scheme", "exact", "Exact"), SWAP("version", "2", "3"),
  SWAP("name", "USDC", "USD Coin"), ALT("maxTimeoutSeconds", "60", "59"),
  SWAP("assetTransferMethod", "eip3009", "permit2"),
  SWAP("paymentFlow", "authorization", "upfront"),
  SWAP("url", "https://author.invalid/check", "https://other.invalid/check"),
  SWAP("url", "https://author.invalid/check", "mcp://tool/check"),
  SWAP("tool", "check", "fmt")
};
