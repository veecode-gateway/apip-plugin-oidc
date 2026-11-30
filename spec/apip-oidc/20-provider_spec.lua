-- Runs apip-oidc against a real OpenID provider: the mockoauth2 Pongo
-- dependency (.pongo/mockoauth2.yml).
local helpers = require "spec.helpers"
local cjson = require "cjson"
local provider = require "spec.fixtures.mock_provider"


local PLUGIN_NAME = "apip-oidc"
local WORKERS = 4
local SESSION_SECRET = ngx.encode_base64("0123456789abcdef0123456789abcdef")


local function upstream_headers(body)
  return cjson.decode(body).headers
end

local function userinfo(headers)
  return cjson.decode(ngx.decode_base64(headers["x-userinfo"]))
end


for _, strategy in helpers.all_strategies() do if strategy ~= "cassandra" then
  describe(PLUGIN_NAME .. ": (provider) [#" .. strategy .. "]", function()
    local client

    lazy_setup(function()
      local bp = helpers.get_db_utils(strategy == "off" and "postgres" or strategy, nil, { PLUGIN_NAME })

      local function route(host, config)
        local r = bp.routes:insert({ hosts = { host } })
        local conf = {
          client_id = provider.CLIENT_ID,
          client_secret = provider.CLIENT_SECRET,
          discovery = provider.DISCOVERY,
        }
        for k, v in pairs(config) do conf[k] = v end
        bp.plugins:insert { name = PLUGIN_NAME, route = { id = r.id }, config = conf }
      end

      route("code.test", { session_secret = SESSION_SECRET })
      route("jwt.test", { bearer_jwt_auth_enable = "yes", unauth_action = "deny" })
      route("introspect.test", {
        introspection_endpoint = provider.INTROSPECTION,
        introspection_endpoint_auth_method = "client_secret_basic",
        bearer_only = "yes",
      })

      assert(helpers.start_kong({
        database   = strategy,
        nginx_conf = "spec/fixtures/custom_nginx.template",
        plugins = "bundled," .. PLUGIN_NAME,
        declarative_config = strategy == "off" and helpers.make_yaml_file() or nil,
        nginx_worker_processes = WORKERS,
      }))
    end)

    lazy_teardown(function()
      helpers.stop_kong(nil, true)
    end)

    before_each(function()
      client = helpers.proxy_client()
    end)

    after_each(function()
      if client then client:close() end
    end)


    describe("authorization code flow", function()

      local function log_in()
        local res = client:get("/anything", { headers = { host = "code.test" } })
        assert.res_status(302, res)
        local authorize = res.headers["Location"]
        assert.matches("^" .. provider.BASE .. "/authorize%?", authorize)
        local state_cookie = provider.cookies(res)

        local callback = provider.authorize(authorize)
        local path = assert(callback:match("^http://code%.test(/.*)$"), callback)

        res = client:get(path, { headers = { host = "code.test", cookie = state_cookie } })
        assert.res_status(302, res)
        assert.equal("/anything", res.headers["Location"])
        return provider.cookies(res)
      end

      it("logs in through the provider and passes the userinfo upstream", function()
        local session_cookie = log_in()
        local res = client:get("/anything", { headers = { host = "code.test", cookie = session_cookie } })
        local headers = upstream_headers(assert.res_status(200, res))
        assert.equal("alice", userinfo(headers).preferred_username)
        assert.is_string(headers["x-access-token"])
        assert.logfile().has.no.line("[error]", true)
      end)

      it("accepts the session cookie on every worker when session_secret is set", function()
        local session_cookie = log_in()
        for _ = 1, WORKERS * 5 do
          local c = helpers.proxy_client()
          local res = c:get("/anything", { headers = { host = "code.test", cookie = session_cookie } })
          assert.res_status(200, res)
          c:close()
        end
      end)
    end)


    describe("bearer JWT", function()

      it("accepts a token the provider signed", function()
        local res = client:get("/anything", {
          headers = { host = "jwt.test", authorization = "Bearer " .. provider.access_token() },
        })
        local headers = upstream_headers(assert.res_status(200, res))
        assert.same({ "user" }, userinfo(headers).realm_access.roles)
      end)

      it("rejects a token with a changed signature", function()
        local token = provider.access_token()
        local tampered = token:sub(1, -5) .. (token:sub(-4) == "AAAA" and "BBBB" or "AAAA")
        local res = client:get("/anything", { headers = { host = "jwt.test", authorization = "Bearer " .. tampered } })
        assert.res_status(401, res)
      end)
    end)


    describe("introspection", function()

      it("accepts a token the provider calls active", function()
        local res = client:get("/anything", {
          headers = { host = "introspect.test", authorization = "Bearer " .. provider.access_token() },
        })
        local headers = upstream_headers(assert.res_status(200, res))
        assert.equal("alice", userinfo(headers).sub)
      end)

      it("rejects a token the provider does not know", function()
        local res = client:get("/anything", { headers = { host = "introspect.test", authorization = "Bearer nonsense" } })
        assert.res_status(401, res)
      end)
    end)
  end)
end end
