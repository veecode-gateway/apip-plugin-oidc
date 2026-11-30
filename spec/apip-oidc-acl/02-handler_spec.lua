local mocks = require "spec.fixtures.oidc_mocks"
local handler = require "kong.plugins.apip-oidc-acl.handler"


local function decide(claims, conf)
  kong.ctx.shared.apip_oidc_userinfo = claims
  conf.roles_claim = conf.roles_claim or "realm_access.roles"
  mocks.access(handler, conf)
  return ngx.status or 200
end


describe("apip-oidc-acl: (handler)", function()
  local state
  before_each(function() state = mocks.setup() end)
  after_each(mocks.teardown)

  local admin = { realm_access = { roles = { "admin", "user" } } }

  it("denies a request apip-oidc did not authenticate", function()
    assert.equal(403, decide(nil, { whitelist = { "admin" } }))
  end)

  it("ignores a userinfo header the client sends", function()
    ngx.req.get_headers = function()
      return { ["x-userinfo"] = ngx.encode_base64('{"realm_access":{"roles":["admin"]}}') }
    end
    assert.equal(403, decide(nil, { whitelist = { "admin" } }))
  end)

  it("allows a role in the whitelist", function()
    assert.equal(200, decide(admin, { whitelist = { "admin" } }))
  end)

  it("denies roles not in the whitelist", function()
    assert.equal(403, decide(admin, { whitelist = { "auditor" } }))
  end)

  it("denies a role in the blacklist", function()
    assert.equal(403, decide(admin, { blacklist = { "user" } }))
  end)

  it("allows roles not in the blacklist", function()
    assert.equal(200, decide(admin, { blacklist = { "guest" } }))
  end)

  it("denies, without an error, claims that lack the roles claim", function()
    assert.equal(403, decide({ sub = "u" }, { whitelist = { "admin" } }))
    assert.equal(403, decide({ realm_access = "x" }, { whitelist = { "admin" } }))
  end)

  it("allows claims without roles when the blacklist is set", function()
    assert.equal(200, decide({ sub = "u" }, { blacklist = { "guest" } }))
  end)

  it("reads a configured roles claim", function()
    assert.equal(200, decide({ groups = { "ops" } }, { whitelist = { "ops" }, roles_claim = "groups" }))
  end)

  it("splits a roles claim given as one string", function()
    assert.equal(200, decide({ scope = "openid read,write" }, { whitelist = { "write" }, roles_claim = "scope" }))
  end)

  it("answers with upstream's message", function()
    decide(admin, { whitelist = { "auditor" } })
    assert.same({ message = "You cannot consume this service" }, state.exit_body)
  end)
end)
