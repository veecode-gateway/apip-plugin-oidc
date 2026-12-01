local mocks = require "spec.fixtures.oidc_mocks"
local handler = require "kong.plugins.apip-oidc.handler"


local USERINFO = "eyJzdWIiOiJzdWIifQ=="


describe("apip-oidc: (handler)", function()
  local state, openidc, headers

  before_each(function()
    state = mocks.setup()
    openidc = state.openidc
    headers = state.headers
  end)

  after_each(mocks.teardown)


  describe("authorization code flow", function()

    it("authenticates without userinfo", function()
      openidc.authenticate = function() return { id_token = { sub = "sub" } }, false end
      mocks.access(handler, { disable_id_token_header = true })
      assert.is_true(state.log_contains("calling authenticate"))
    end)

    it("sets the credential and the userinfo header from userinfo", function()
      openidc.authenticate = function() return { user = { sub = "sub" } }, false end
      mocks.access(handler, { userinfo_header_name = "X-Userinfo" })
      assert.equal("sub", ngx.ctx.authenticated_credential.id)
      assert.equal(USERINFO, headers["X-Userinfo"])
    end)

    it("sets no access token header without an access token", function()
      openidc.authenticate = function() return { id_token = { sub = "sub" } }, false end
      mocks.access(handler, { disable_id_token_header = true, access_token_header_name = "X-Access-Token" })
      assert.is_nil(headers["X-Access-Token"])
    end)

    it("sets the access token header", function()
      openidc.authenticate = function()
        return { id_token = { sub = "sub" }, access_token = "ACCESS_TOKEN" }, false
      end
      mocks.access(handler, { access_token_header_name = "X-Access-Token", disable_id_token_header = true })
      assert.equal("ACCESS_TOKEN", headers["X-Access-Token"])
    end)

    it("sets no ID token header without an ID token", function()
      openidc.authenticate = function() return {}, false end
      mocks.access(handler, { id_token_header_name = "X-ID-Token" })
      assert.is_nil(headers["X-ID-Token"])
    end)

    it("sets the ID token header", function()
      openidc.authenticate = function() return { id_token = { sub = "sub" } }, false end
      mocks.access(handler, { id_token_header_name = "X-ID-Token" })
      assert.equal(USERINFO, headers["X-ID-Token"])
    end)

    it("sets headers from claims", function()
      openidc.authenticate = function()
        return { user = { sub = "sub", email = "ghost@localhost" }, id_token = { sub = "sub", aud = "aud123" } }, false
      end
      mocks.access(handler, { disable_id_token_header = true, disable_userinfo_header = true,
                       header_names = { "X-Email", "X-Aud" }, header_claims = { "email", "aud" } })
      assert.equal("ghost@localhost", headers["X-Email"])
      assert.equal("aud123", headers["X-Aud"])
    end)

    it("answers 500 when authentication fails", function()
      openidc.authenticate = function() return nil, "boom" end
      mocks.access(handler, {})
      assert.equal(500, ngx.status)
    end)

    it("answers 401 when unauth_action is deny", function()
      openidc.authenticate = function(_, _, unauth_action)
        if unauth_action == "deny" then return nil, "unauthorized request" end
        return {}, nil
      end
      mocks.access(handler, { unauth_action = "deny" })
      assert.equal(401, ngx.status)
    end)

    it("answers 401 for an ID token whose audience is neither a string nor a list", function()
      openidc.authenticate = function() return { id_token = { sub = "sub", aud = 42 } }, nil end
      mocks.access(handler, {})
      assert.equal(401, ngx.status)
      assert.is_nil(ngx.ctx.authenticated_credential)
    end)

    it("accepts an ID token whose audience is a list", function()
      openidc.authenticate = function() return { id_token = { sub = "sub", aud = { "a", "b" } } }, nil end
      mocks.access(handler, { disable_id_token_header = true })
      assert.is_nil(ngx.status)
      assert.equal("sub", ngx.ctx.authenticated_credential.id)
    end)

    it("redirects to the recovery page when authentication fails", function()
      openidc.authenticate = function() return nil, "boom" end
      mocks.access(handler, { recovery_page_path = "/recover" })
      assert.equal("/recover", state.redirected_to)
    end)
  end)


  describe("identity headers the client sent", function()
    local names = { userinfo_header_name = "X-Userinfo", id_token_header_name = "X-ID-Token",
                    access_token_header_name = "X-Access-Token" }

    local function conf(extra)
      local c = {}
      for k, v in pairs(names) do c[k] = v end
      for k, v in pairs(extra) do c[k] = v end
      return c
    end

    it("are removed on a filtered path", function()
      mocks.access(handler, conf({ filters = "^/" }))
      assert.is_true(state.cleared["X-Userinfo"])
      assert.is_true(state.cleared["X-ID-Token"])
      assert.is_true(state.cleared["X-Access-Token"])
    end)

    it("are removed when another plugin authenticated the request", function()
      kong.client.get_credential = function() return { consumer_id = "user" } end
      mocks.access(handler, conf({ skip_already_auth_requests = true }))
      assert.is_true(state.cleared["X-Userinfo"])
    end)

    it("include the claim headers", function()
      mocks.access(handler, conf({ filters = "^/", header_names = { "X-Email" }, header_claims = { "email" } }))
      assert.is_true(state.cleared["X-Email"])
    end)

    it("leave Authorization, which carries the client's bearer token", function()
      mocks.access(handler, conf({ filters = "^/", access_token_header_name = "Authorization" }))
      assert.is_nil(state.cleared["Authorization"])
    end)
  end)

  describe("session_secret", function()

    it("hands the decoded secret to lua-resty-session", function()
      local seen
      openidc.authenticate = function(_, _, _, session_opts) seen = session_opts; return {}, nil end
      -- the mocks replace ngx.encode_base64, so the secret is given encoded
      mocks.access(handler, { session_secret = "czNjcjN0" })
      assert.same({ secret = "s3cr3t" }, seen)
    end)

    it("leaves lua-resty-session's defaults without a secret", function()
      local seen = "unset"
      openidc.authenticate = function(_, _, _, session_opts) seen = session_opts; return {}, nil end
      mocks.access(handler, {})
      assert.is_nil(seen)
    end)

    it("hands shm storage to lua-resty-session", function()
      local seen
      openidc.authenticate = function(_, _, _, session_opts) seen = session_opts; return {}, nil end
      ngx.shared = { zone = {} }
      mocks.access(handler, { session_storage = "shm", session_shm_zone = "zone" })
      assert.same({ storage = "shm", shm = { zone = "zone" } }, seen)
    end)

    it("answers 500 when the shm zone is not declared", function()
      local called
      openidc.authenticate = function() called = true; return {}, nil end
      ngx.shared = {}
      mocks.access(handler, { session_storage = "shm", session_shm_zone = "zone" })
      assert.equal(500, ngx.status)
      assert.is_nil(called)
    end)

    it("hands redis storage to lua-resty-session", function()
      local seen
      openidc.authenticate = function(_, _, _, session_opts) seen = session_opts; return {}, nil end
      mocks.access(handler, { session_storage = "redis", session_redis_host = "r", session_redis_port = 6380,
                              session_redis_database = 2, session_redis_ssl = true, session_redis_ssl_verify = false })
      assert.same({ storage = "redis", redis = { host = "r", port = 6380, database = 2, ssl = true,
                                                 ssl_verify = false, pool = "apip-oidc:r:6380:2::" } }, seen)
    end)

    it("answers 500 for a secret that is not base64", function()
      local called
      openidc.authenticate = function() called = true; return {}, nil end
      mocks.access(handler, { session_secret = "not base64!" })
      assert.equal(500, ngx.status)
      assert.is_nil(called)
    end)
  end)

  describe("claims for apip-oidc-acl", function()

    it("shares the userinfo from the authorization code flow", function()
      openidc.authenticate = function() return { user = { sub = "u", roles = { "a" } }, id_token = { sub = "u" } }, nil end
      mocks.access(handler, { disable_userinfo_header = true, disable_id_token_header = true, disable_access_token_header = true })
      assert.same({ "a" }, kong.ctx.shared.apip_oidc_userinfo.roles)
    end)

    it("falls back to the ID token without userinfo", function()
      openidc.authenticate = function() return { id_token = { sub = "u", roles = { "b" } } }, nil end
      mocks.access(handler, { disable_userinfo_header = true, disable_id_token_header = true, disable_access_token_header = true })
      assert.same({ "b" }, kong.ctx.shared.apip_oidc_userinfo.roles)
    end)

    it("shares the introspection result", function()
      openidc.introspect = function() return { active = true, sub = "u", roles = { "c" } }, nil end
      mocks.bearer("xxx")
      mocks.access(handler, { introspection_endpoint = "x", bearer_only = true, disable_userinfo_header = true, disable_id_token_header = true, disable_access_token_header = true })
      assert.same({ "c" }, kong.ctx.shared.apip_oidc_userinfo.roles)
    end)

    it("shares the claims of a verified bearer JWT", function()
      mocks.bearer("xxx")
      openidc.get_discovery_doc = function() return { issuer = "i" } end
      openidc.bearer_jwt_verify = function() return { iss = "i", sub = "u", roles = { "d" } }, nil end
      mocks.access(handler, { bearer_jwt_auth_enable = true, client_id = "a", disable_userinfo_header = true, disable_id_token_header = true, disable_access_token_header = true })
      assert.same({ "d" }, kong.ctx.shared.apip_oidc_userinfo.roles)
    end)

    it("shares nothing when authentication fails", function()
      openidc.introspect = function() return {}, "invalid token" end
      mocks.bearer("xxx")
      mocks.access(handler, { introspection_endpoint = "x", bearer_only = true, realm = "kong" })
      assert.is_nil(kong.ctx.shared.apip_oidc_userinfo)
    end)
  end)

  describe("skip_already_auth_requests", function()

    it("skips a request another plugin authenticated", function()
      kong.client.get_credential = function() return { consumer_id = "user" } end
      local called
      openidc.authenticate = function() called = true; return nil, "error" end
      mocks.access(handler, { skip_already_auth_requests = true })
      assert.is_nil(called)
    end)

    it("authenticates a request without a credential", function()
      local called
      openidc.authenticate = function() called = true; return nil, "error" end
      mocks.access(handler, { skip_already_auth_requests = true })
      assert.is_true(called)
    end)
  end)


  describe("introspection", function()

    it("introspects a bearer token without userinfo", function()
      openidc.introspect = function() return { active = true, sub = "sub" }, nil end
      mocks.bearer("xxx")
      mocks.access(handler, { introspection_endpoint = "x", disable_userinfo_header = true })
      assert.is_true(state.log_contains("introspect succeeded"))
    end)

    it("sets the userinfo header from the introspection result", function()
      openidc.introspect = function() return { active = true, sub = "sub" }, nil end
      mocks.bearer("xxx")
      mocks.access(handler, { introspection_endpoint = "x", userinfo_header_name = "X-Userinfo" })
      assert.is_true(state.log_contains("introspect succeeded"))
      assert.equal(USERINFO, headers["X-Userinfo"])
    end)

    it("falls back to the authorization code flow without a bearer token", function()
      openidc.authenticate = function() return {}, nil end
      mocks.access(handler, { introspection_endpoint = "x", userinfo_header_name = "X-Userinfo" })
      assert.is_false(state.log_contains("error"))
      assert.is_nil(headers["X-Userinfo"])
    end)

    it("accepts a good token with bearer_only", function()
      openidc.introspect = function() return { active = true, sub = "sub" }, false end
      mocks.bearer("xxx")
      mocks.access(handler, { introspection_endpoint = "x", bearer_only = true, realm = "kong",
                       userinfo_header_name = "X-Userinfo" })
      assert.equal(USERINFO, headers["X-Userinfo"])
    end)

    it("rejects an answer whose active claim is not the boolean true", function()
      for _, active in ipairs({ "false", 1, "true" }) do
        openidc.introspect = function() return { active = active, sub = "sub" }, nil end
        mocks.bearer("xxx")
        ngx.status = nil
        mocks.access(handler, { introspection_endpoint = "x", bearer_only = true, realm = "kong" })
        assert.equal(401, ngx.status)
        assert.equal('Bearer realm="kong",error="invalid token"', ngx.header["WWW-Authenticate"])
      end
    end)

    it("rejects a bad token with bearer_only", function()
      openidc.introspect = function() return {}, "validation failed" end
      mocks.bearer("xxx")
      mocks.access(handler, { introspection_endpoint = "x", bearer_only = true, realm = "kong",
                       userinfo_header_name = "X-Userinfo" })
      assert.equal('Bearer realm="kong",error="validation failed"', ngx.header["WWW-Authenticate"])
      assert.equal(401, ngx.status)
      assert.is_false(state.log_contains("introspect succeeded"))
    end)

    it("maps claims to headers with use_jwks", function()
      openidc.bearer_jwt_verify = function() return { foo = "bar" }, false end
      mocks.bearer("xxx")
      mocks.access(handler, { introspection_endpoint = "x", bearer_only = true, use_jwks = true,
                       disable_userinfo_header = true,
                       header_names = { "X-Foo", "present" }, header_claims = { "foo", "not" } })
      assert.equal("bar", headers["X-Foo"])
      assert.is_nil(headers["present"])
    end)

    it("sets no claim headers when names and claims differ in length", function()
      openidc.bearer_jwt_verify = function() return { foo = "bar" }, false end
      mocks.bearer("xxx")
      mocks.access(handler, { introspection_endpoint = "x", bearer_only = true, use_jwks = true,
                       disable_userinfo_header = true,
                       header_names = { "X-Foo" }, header_claims = { "foo", "incorrect" } })
      assert.is_nil(headers["X-Foo"])
    end)

    it("answers 403 when the token lacks the scope", function()
      openidc.bearer_jwt_verify = function() return { scope = "foo" }, false end
      mocks.bearer("xxx")
      mocks.access(handler, { introspection_endpoint = "x", bearer_only = true, use_jwks = true,
                       userinfo_header_name = "X-Userinfo", validate_scope = true, scope = "bar" })
      assert.equal(403, ngx.status)
    end)

    it("answers 403 when the token has no scope", function()
      openidc.bearer_jwt_verify = function() return { foo = "bar" }, false end
      mocks.bearer("xxx")
      mocks.access(handler, { introspection_endpoint = "x", bearer_only = true, use_jwks = true,
                       userinfo_header_name = "X-Userinfo", validate_scope = true, scope = "bar" })
      assert.equal(403, ngx.status)
    end)

    it("accepts a token with the scope", function()
      openidc.bearer_jwt_verify = function() return { scope = "foo bar" }, false end
      mocks.bearer("xxx")
      mocks.access(handler, { introspection_endpoint = "x", bearer_only = true, use_jwks = true,
                       userinfo_header_name = "X-Userinfo", validate_scope = true, scope = "bar" })
      assert.is_nil(ngx.status)
    end)
  end)


  describe("bearer JWT auth", function()

    it("sets the credential and groups from a valid JWT", function()
      mocks.bearer("xxx")
      openidc.get_discovery_doc = function() return { issuer = "https://oidc" } end
      openidc.bearer_jwt_verify = function()
        return { iss = "https://oidc", sub = "sub111", aud = "aud222", groups = { "users" } }, nil, "xxx"
      end
      mocks.access(handler, { bearer_jwt_auth_enable = true, client_id = "aud222", groups_claim = "groups",
                       userinfo_header_name = "x-userinfo" })
      assert.equal("sub111", ngx.ctx.authenticated_credential.id)
      assert.same({ "users" }, kong.ctx.shared.authenticated_groups)
    end)

    it("passes ssl_verify to the discovery and verification calls", function()
      mocks.bearer("xxx")
      local seen = {}
      openidc.get_discovery_doc = function(opts) seen[#seen + 1] = opts.ssl_verify; return { issuer = "i" } end
      openidc.bearer_jwt_verify = function(opts) seen[#seen + 1] = opts.ssl_verify; return nil, "x" end
      openidc.authenticate = function() return nil, "error" end
      mocks.access(handler, { bearer_jwt_auth_enable = true, client_id = "a", ssl_verify = false })
      assert.same({ "no", "no", "no" }, seen) -- discovery, verification, discovery for the code flow
    end)

    it("never uses openidc's jwt_verification cache", function()
      mocks.bearer("xxx")
      local seen = {}
      openidc.get_discovery_doc = function() return { issuer = "i" } end
      openidc.bearer_jwt_verify = function(opts) seen[#seen + 1] = opts.jwt_verification_cache_ignore; return nil, "x" end
      openidc.authenticate = function() return nil, "error" end
      mocks.access(handler, { bearer_jwt_auth_enable = true, client_id = "a" })
      mocks.access(handler, { introspection_endpoint = "x", use_jwks = true })
      assert.same({ true, true }, seen)
    end)

    it("falls back to the authorization code flow when the JWT is invalid", function()
      mocks.bearer("xxx")
      local called
      openidc.get_discovery_doc = function() return { issuer = "https://oidc" } end
      openidc.bearer_jwt_verify = function() return nil, "JWT expired" end
      openidc.authenticate = function() called = true; return nil, "error" end
      mocks.access(handler, { bearer_jwt_auth_enable = true, client_id = "aud222" })
      assert.is_true(called)
    end)
  end)
end)
