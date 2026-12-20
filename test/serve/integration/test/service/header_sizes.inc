static void headers(void) {
  static const char suffix[] = " HTTP/1.1\r\n";
  for (size_t n=2047; n<=2049; ++n) {
    put("POST /");
    repeat('x',n-used-(sizeof suffix-1));
    put(suffix);
    REQUIRE(used == n);
    put(HOST MEDIA TWO END);
    decline(n > 2048 ? "414 URI Too Long" : "404 Not Found");
  }
  for (unsigned n=63; n<=65; ++n) {
    put(STANDARD);
    for (unsigned i=3; i<n; ++i) {
      char name[48];
      int k = snprintf(name,sizeof name,"X-Field-%u: 1\r\n",i);
      REQUIRE(k > 0 && (size_t)k < sizeof name);
      put(name);
    }
    put(END);
    if (n <= 64) offered(send_packet());
    else decline(LARGE);
  }
  for (size_t n=32767; n<=32769; ++n) {
    put(STANDARD "X-Size: ");
    repeat('Y',n-used-4);
    put("\r\n" END);
    REQUIRE(used == n+2);
    if (n <= 32768) offered(send_packet());
    else decline(LARGE);
  }
  /* An unknown path isolates the field size from any decoder or tool.
     Below and at the cap the head must reach path selection. */
  for (size_t n=16383; n<=16385; ++n) {
    put("POST /unused HTTP/1.1\r\n" HOST MEDIA TWO "PAYMENT-SIGNATURE: ");
    repeat('A',n);
    put("\r\n" END);
    decline(n <= 16384 ? "404 Not Found" : LARGE);
  }
  put(BEGIN HOST MEDIA "Content-Length: 8388609\r\n\r\n");
  decline("413 Content Too Large");
  REQUIRE(offers == 4 && rejected == 9);
}

static void mixed(void) {
  static const char *const extras[] = {
    "Content-Length: 3\r\n",
    "PAYMENT-SIGNATURE: e30=\r\npayment-signature: e30=\r\n",
    "PAYMENT-REQUIRED: e30=\r\n","Payment-Response: e30=\r\n",
    "X-Payment: e30=\r\n","x-payment-response: e30=\r\n",
    "MCP-Protocol-Version: 2026-07-28\r\n","Mcp-Method: tools/call\r\n",
    "MCP-Session-Id: session\r\n","MCP-Name: list-base\r\n",
    "X Bad: word\r\n", "X-Good: first\r\n more\r\n",
    "X-Byte: \001\r\n","X-Byte: \177\r\n","X-Byte: \200\r\n"
  };
  for (size_t i=0; i<sizeof extras/sizeof extras[0]; ++i) {
    put(STANDARD);
    put(extras[i]);
    put(END);
    decline(BAD);
  }
  put(STANDARD "X-Byte: ");
  repeat(0,1);
  put("\r\n" END);
  decline(BAD);
  put("POST /mcp HTTP/1.1\r\n" HOST MEDIA TWO
      "Accept: application/json, text/event-stream\r\n"
      "PAYMENT-SIGNATURE: e30=\r\n" END);
  decline(BAD);
  put(STANDARD "PAYMENT-SIGNATURE: ");
  repeat('A',16385);
  put("\r\n" END);
  decline(LARGE);
  put(STANDARD END);
  offered(send_packet());
  REQUIRE(rejected == 18 && offers == 1);
}
