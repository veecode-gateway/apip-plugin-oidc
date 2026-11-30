local schema_def = require "kong.plugins.apip-oidc-acl.schema"
local v = require("spec.helpers").validate_plugin_config_schema


describe("apip-oidc-acl: (schema)", function()

  it("is named apip-oidc-acl", function()
    assert.equal("apip-oidc-acl", schema_def.name)
  end)

  it("reads Keycloak realm roles by default", function()
    local config = assert(v({ whitelist = { "admin" } }, schema_def))
    assert.equal("realm_access.roles", config.config.roles_claim)
  end)

  it("accepts another roles claim", function()
    local config = assert(v({ blacklist = { "guest" }, roles_claim = "groups" }, schema_def))
    assert.equal("groups", config.config.roles_claim)
  end)

  it("requires a whitelist or a blacklist", function()
    local ok = v({}, schema_def)
    assert.falsy(ok)
  end)

  it("rejects both a whitelist and a blacklist", function()
    local ok = v({ whitelist = { "a" }, blacklist = { "b" } }, schema_def)
    assert.falsy(ok)
  end)

  it("cannot be scoped to a consumer", function()
    local ok, err = v({ whitelist = { "a" } }, schema_def, { consumer = { id = "6ec4e8a3-0c3e-4a19-9c5f-2f2f2ba1c5a9" } })
    assert.falsy(ok)
    assert.is_not_nil(err.consumer)
  end)
end)
