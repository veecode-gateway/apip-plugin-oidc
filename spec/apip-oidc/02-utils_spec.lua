local utils = require "kong.plugins.apip-oidc.utils"
local mocks = require "spec.fixtures.oidc_mocks"


describe("apip-oidc: (utils)", function()

  it("maps the plugin config to lua-resty-openidc options", function()
    local opts = utils.get_options({
      client_id = 1,
      client_secret = 2,
      discovery = "d",
      scope = "openid",
      redirect_uri = "/cb",
      ssl_verify = false,
      token_endpoint_auth_method = "client_secret_post",
      introspection_endpoint_auth_method = "client_secret_basic",
      filters = "pattern1,pattern2,pattern3",
      logout_path = "/logout",
      redirect_after_logout_uri = "/login",
      userinfo_header_name = "X-UI",
      id_token_header_name = "X-ID",
      access_token_header_name = "Authorization",
      access_token_as_bearer = true,
      disable_userinfo_header = true,
      disable_id_token_header = true,
      disable_access_token_header = true,
    })

    assert.equal(1, opts.client_id)
    assert.equal(2, opts.client_secret)
    assert.equal("d", opts.discovery)
    assert.equal("openid", opts.scope)
    assert.equal("no", opts.ssl_verify)
    assert.equal("client_secret_post", opts.token_endpoint_auth_method)
    assert.equal("client_secret_basic", opts.introspection_endpoint_auth_method)
    assert.equal("/cb", opts.redirect_uri)
    assert.is_true(opts.jwt_verification_cache_ignore)
    assert.is_true(opts.introspection_cache_ignore)
    assert.equal("/logout", opts.logout_path)
    assert.equal("/login", opts.redirect_after_logout_uri)
    assert.equal("X-UI", opts.userinfo_header_name)
    assert.equal("X-ID", opts.id_token_header_name)
    assert.equal("Authorization", opts.access_token_header_name)
    assert.is_true(opts.access_token_as_bearer)
    assert.is_true(opts.disable_userinfo_header)
    assert.is_true(opts.disable_id_token_header)
    assert.is_true(opts.disable_access_token_header)
    assert.same({ "pattern1", "pattern2", "pattern3" }, opts.filters)
  end)

  it("finds a common item between strings and lists", function()
    assert.is_false(utils.has_common_item(nil, "aud1"))
    assert.is_true(utils.has_common_item("aud1", "aud1"))
    assert.is_false(utils.has_common_item("aud1", "aud2"))
    assert.is_false(utils.has_common_item({ "aud1", "aud2" }, "aud3"))
    assert.is_true(utils.has_common_item({ "aud1", "aud2" }, "aud2"))
    assert.is_false(utils.has_common_item("aud1", { "aud2", "aud3" }))
    assert.is_true(utils.has_common_item("aud2", { "aud2", "aud3" }))
    assert.is_true(utils.has_common_item({ "aud2", "aud3", "aud4" }, { "aud4", "aud5" }))
    assert.is_false(utils.has_common_item({ "aud2", "aud3", "aud4" }, { "aud5", "aud6" }))
  end)

  describe("has_bearer_access_token", function()
    before_each(mocks.setup)
    after_each(mocks.teardown)

    it("is false without an Authorization header", function()
      assert.is_false(utils.has_bearer_access_token())
    end)

    it("is false for another scheme", function()
      ngx.req.get_headers = function() return { Authorization = "Basic eHh4" } end
      assert.is_false(utils.has_bearer_access_token())
    end)

    it("is true for a bearer token", function()
      mocks.bearer("xxx")
      assert.is_true(utils.has_bearer_access_token())
    end)
  end)

  it("sets the credential without changing the claims", function()
    mocks.setup()
    local claims = { sub = "s", preferred_username = "p", username = "u", id = "i" }
    utils.setCredentials(claims)
    assert.same({ sub = "s", preferred_username = "p", username = "u", id = "i" }, claims)
    assert.equal("s", ngx.ctx.authenticated_credential.id)
    assert.equal("p", ngx.ctx.authenticated_credential.username)
    mocks.teardown()
  end)
end)
