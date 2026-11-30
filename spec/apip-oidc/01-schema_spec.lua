local schema_def = require "kong.plugins.apip-oidc.schema"
local v = require("spec.helpers").validate_plugin_config_schema


local MINIMAL = {
  client_id = "kong",
  client_secret = "secret",
  discovery = "https://idp.test/.well-known/openid-configuration",
}


describe("apip-oidc: (schema)", function()

  it("is named apip-oidc", function()
    assert.equal("apip-oidc", schema_def.name)
  end)

  it("verifies the provider's TLS certificate by default", function()
    local config = assert(v(MINIMAL, schema_def))
    assert.equal("yes", config.config.ssl_verify)
  end)

  it("accepts ssl_verify = no", function()
    local conf = { ssl_verify = "no" }
    for k, val in pairs(MINIMAL) do conf[k] = val end
    local config = assert(v(conf, schema_def))
    assert.equal("no", config.config.ssl_verify)
  end)

  it("generates a random 32-byte session_secret by default", function()
    local config = assert(v(MINIMAL, schema_def))
    local secret = ngx.decode_base64(config.config.session_secret)
    assert.equal(32, #secret)
  end)

  it("accepts a base64 session_secret", function()
    local conf = { session_secret = ngx.encode_base64("0123456789abcdef0123456789abcdef") }
    for k, val in pairs(MINIMAL) do conf[k] = val end
    assert(v(conf, schema_def))
  end)

  it("rejects a session_secret that is not base64", function()
    local conf = { session_secret = "not base64!" }
    for k, val in pairs(MINIMAL) do conf[k] = val end
    local ok, err = v(conf, schema_def)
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
