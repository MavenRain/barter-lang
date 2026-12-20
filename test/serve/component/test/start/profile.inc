static void configure(ServeConfig *cfg, ServeTransportPolicy *policy, int tls,
                      unsigned local, unsigned price, unsigned peer, const char *path) {
  char listen_port[6], price_port[6], base[128], pay[43], a[20], b[20];
  const char *network = tls ? "eip155:8453" : "eip155:84532";
  ServeTokenInput token = {{a,sizeof a},6,{"fixture",7},{"q",1}};
  ServeProfileReference reference = {
    {network,0},{{b,sizeof b},6,{"fixture",7},{"q",1}}
  };
  int n;
  ServeConfigResult parsed;
  ServeSetting settings[7];
  memset(a,71,sizeof a);
  memset(b,71,sizeof b);
  pay[0] = '0';
  pay[1] = 'x';
  memset(pay+2,'9',40);
  pay[42] = 0;
  n = snprintf(listen_port,sizeof listen_port,"%u",local);
  CHECK(n > 0 && (size_t)n < sizeof listen_port);
  n = snprintf(price_port,sizeof price_port,"%u",price);
  CHECK(n > 0 && (size_t)n < sizeof price_port);
  policy->transport = tls ? SERVE_HTTPS : SERVE_TEST_LOOPBACK;
  policy->assigned_port = tls ? 0 : peer;
  n = tls ? snprintf(base,sizeof base,"https://dry.invalid:4443/alpha")
          : snprintf(base,sizeof base,"http://127.0.0.1:%u",peer);
  CHECK(n > 0 && (size_t)n < sizeof base);
  reference.network.len = strlen(network);
  settings[0] = (ServeSetting){SERVE_LISTEN,{listen_port,strlen(listen_port)},NULL};
  settings[1] = (ServeSetting){SERVE_PRICE_PORT,{price_port,strlen(price_port)},NULL};
  settings[2] = (ServeSetting){SERVE_ORIGIN,{"https://caller.invalid",22},NULL};
  settings[3] = (ServeSetting){SERVE_FACILITATOR,{base,strlen(base)},NULL};
  settings[4] = (ServeSetting){SERVE_PAY_TO,{pay,42},NULL};
  settings[5] = (ServeSetting){SERVE_PROFILE,{network,strlen(network)},&token};
  settings[6] = (ServeSetting){SERVE_COUNTS,{path,strlen(path)},NULL};
  parsed = serve_config_validate(settings,7,&reference,policy,cfg);
  CHECK(parsed.field == SERVE_NO_FIELD && parsed.reason == SERVE_CFG_OK);
}
