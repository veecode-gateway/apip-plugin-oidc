local utils = require "kong.plugins.apip-oidc.utils"
local mocks = require "spec.fixtures.oidc_mocks"


describe("apip-oidc: (utils)", function()

  it("builds the redirect URI from the request path", function()
    local fake_ngx = {
      var = { request_uri = "/path?some=stuff" },
      req = { get_uri_args = function() return nil end },
    }
    assert.equal("/path/", utils.get_redirect_uri(fake_ngx))

    fake_ngx.var.request_uri = "/long/path/"
    assert.equal("/long/path", utils.get_redirect_uri(fake_ngx))

    fake_ngx.req.get_uri_args = function() return { code = 1 } end
    assert.equal("/long/path/", utils.get_redirect_uri(fake_ngx))
  end)

  it("maps the plugin config to lua-resty-openidc options", function()
    local opts = utils.get_options({
      client_id = 1,
      client_secret = 2,
      discovery = "d",
      scope = "openid",
      response_type = "code",
      ssl_verify = "no",
      token_endpoint_auth_method = "client_secret_post",
      introspection_endpoint_auth_method = "client_secret_basic",
      filters = "pattern1,pattern2,pattern3",
      logout_path = "/logout",
      redirect_after_logout_uri = "/login",
      userinfo_header_name = "X-UI",
      id_token_header_name = "X-ID",
      access_token_header_name = "Authorization",
      access_token_as_bearer = "yes",
      disable_userinfo_header = "yes",
      disable_id_token_header = "yes",
      disable_access_token_header = "yes",
    }, { var = { request_uri = "/path" }, req = { get_uri_args = function() return nil end } })

    assert.equal(1, opts.client_id)
    assert.equal(2, opts.client_secret)
    assert.equal("d", opts.discovery)
    assert.equal("openid", opts.scope)
    assert.equal("code", opts.response_type)
    assert.equal("no", opts.ssl_verify)
    assert.equal("client_secret_post", opts.token_endpoint_auth_method)
    assert.equal("client_secret_basic", opts.introspection_endpoint_auth_method)
    assert.equal("/path/", opts.redirect_uri)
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
end)
