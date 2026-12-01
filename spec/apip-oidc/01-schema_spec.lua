local schema_def = require "kong.plugins.apip-oidc.schema"
local v = require("spec.helpers").validate_plugin_config_schema


local MINIMAL = {
  client_id = "kong",
  client_secret = "secret",
  discovery = "https://idp.test/.well-known/openid-configuration",
  redirect_uri = "/callback",
}

local function with(extra)
  local conf = {}
  for k, val in pairs(MINIMAL) do conf[k] = val end
  for k, val in pairs(extra) do conf[k] = val end
  return conf
end


describe("apip-oidc: (schema)", function()

  it("is named apip-oidc", function()
    assert.equal("apip-oidc", schema_def.name)
  end)

  it("verifies the provider's TLS certificate by default", function()
    local config = assert(v(MINIMAL, schema_def))
    assert.is_true(config.config.ssl_verify)
  end)

  it("takes booleans, not the strings yes and no", function()
    assert(v(with({ ssl_verify = false, bearer_only = true }), schema_def))
    local ok, err = v(with({ ssl_verify = "no" }), schema_def)
    assert.falsy(ok)
    assert.is_not_nil(err.config.ssl_verify)
  end)

  it("accepts only the documented enumerated values", function()
    for field, good in pairs({ unauth_action = "deny", token_endpoint_auth_method = "client_secret_basic",
                               introspection_endpoint_auth_method = "client_secret_jwt" }) do
      assert(v(with({ [field] = good }), schema_def))
      local ok, err = v(with({ [field] = "other" }), schema_def)
      assert.falsy(ok)
      assert.is_not_nil(err.config[field])
    end
  end)

  it("has no response_type or introspection_cache_ignore any more", function()
    for _, field in ipairs({ "response_type", "introspection_cache_ignore" }) do
      local ok, err = v(with({ [field] = "x" }), schema_def)
      assert.falsy(ok)
      assert.is_not_nil(err.config[field])
    end
  end)

  it("requires a discovery URL, with no default", function()
    local conf = with({})
    conf.discovery = nil
    local ok, err = v(conf, schema_def)
    assert.falsy(ok)
    assert.is_not_nil(err.config.discovery)
  end)

  it("requires redirect_uri only when the plugin can start a login", function()
    local conf = with({})
    conf.redirect_uri = nil
    local ok, err = v(conf, schema_def)
    assert.falsy(ok)
    assert.matches("redirect_uri is required", err["@entity"][1], 1, true)
    conf.unauth_action = "deny"
    assert(v(conf, schema_def))
    conf.unauth_action, conf.bearer_only = "auth", true
    assert(v(conf, schema_def))
  end)

  it("takes a path or an http(s) URL as redirect_uri", function()
    assert(v(with({ redirect_uri = "https://app.test/callback" }), schema_def))
    local ok, err = v(with({ redirect_uri = "callback" }), schema_def)
    assert.falsy(ok)
    assert.is_not_nil(err.config.redirect_uri)
  end)

  it("caches discovery and keys for an hour, and introspection not at all, by default", function()
    local conf = assert(v(MINIMAL, schema_def)).config
    assert.equal(3600, conf.discovery_cache_ttl)
    assert.equal(3600, conf.jwks_cache_ttl)
    assert.equal(30, conf.jwks_refresh_min_interval)
    assert.equal(0, conf.introspection_cache_ttl)
  end)

  it("maps no consumer by default, and looks one up by username, then custom_id", function()
    local conf = assert(v(MINIMAL, schema_def)).config
    assert.equal(ngx.null, conf.consumer_claim)
    assert.same({ "username", "custom_id" }, conf.consumer_by)
    assert.is_false(conf.consumer_optional)
    local ok, err = v(with({ consumer_by = { "email" } }), schema_def)
    assert.falsy(ok)
    assert.is_not_nil(err.config.consumer_by)
  end)

  it("keeps sessions in the cookie by default, and offers shm and redis", function()
    local conf = assert(v(MINIMAL, schema_def)).config
    assert.equal("cookie", conf.session_storage)
    assert.equal("sessions", conf.session_shm_zone)
    assert.equal(6379, conf.session_redis_port)
    assert(v(with({ session_storage = "redis", session_redis_host = "redis.test",
                    session_redis_password = "{vault://env/redis}" }), schema_def))
    local ok, err = v(with({ session_storage = "memcached" }), schema_def)
    assert.falsy(ok)
    assert.is_not_nil(err.config.session_storage)
  end)

  it("accepts vault references for the secrets", function()
    assert(v(with({ client_secret = "{vault://env/oidc-secret}", session_secret = "{vault://env/session}" }),
             schema_def))
  end)

  it("generates a random 32-byte session_secret by default", function()
    local config = assert(v(MINIMAL, schema_def))
    local secret = ngx.decode_base64(config.config.session_secret)
    assert.equal(32, #secret)
  end)

  it("accepts a base64 session_secret", function()
    assert(v(with({ session_secret = ngx.encode_base64("0123456789abcdef0123456789abcdef") }), schema_def))
  end)

  it("rejects a session_secret that is not base64", function()
    local ok, err = v(with({ session_secret = "not base64!" }), schema_def)
    assert.falsy(ok)
    assert.is_not_nil(err.config.session_secret)
  end)

  it("requires a client id and secret", function()
    local ok, err = v({}, schema_def)
    assert.falsy(ok)
    assert.is_not_nil(err.config.client_id)
    assert.is_not_nil(err.config.client_secret)
  end)

  it("cannot be scoped to a consumer", function()
    local ok, err = v(MINIMAL, schema_def, { consumer = { id = "6ec4e8a3-0c3e-4a19-9c5f-2f2f2ba1c5a9" } })
    assert.falsy(ok)
    assert.is_not_nil(err.consumer)
  end)
end)
