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
          redirect_uri = "/cb",
          discovery = provider.DISCOVERY,
        }
        for k, v in pairs(config) do conf[k] = v end
        bp.plugins:insert { name = PLUGIN_NAME, route = { id = r.id }, config = conf }
      end

      route("code.test", { session_secret = SESSION_SECRET })
      route("jwt.test", { bearer_jwt_auth_enable = true, unauth_action = "deny" })
      route("filtered.test", { filters = "^/" })
      route("noinfo.test", { bearer_jwt_auth_enable = true, unauth_action = "deny", disable_userinfo_header = true })

      local consumer = bp.consumers:insert({ username = "bob" })
      bp.keyauth_credentials:insert({ key = "bob-key", consumer = { id = consumer.id } })
      local skip = bp.routes:insert({ hosts = { "skip.test" } })
      bp.plugins:insert { name = "key-auth", route = { id = skip.id } }
      bp.plugins:insert { name = PLUGIN_NAME, route = { id = skip.id }, config = {
        client_id = provider.CLIENT_ID,
        client_secret = provider.CLIENT_SECRET,
        redirect_uri = "/cb",
        discovery = provider.DISCOVERY,
        skip_already_auth_requests = true,
      } }

      bp.consumers:insert({ username = "alice" })
      local jwt_conf = { bearer_jwt_auth_enable = true, unauth_action = "deny" }
      local function with(extra)
        local c = {}
        for k, v in pairs(jwt_conf) do c[k] = v end
        for k, v in pairs(extra) do c[k] = v end
        return c
      end
      route("consumer.test", with({ consumer_claim = "preferred_username" }))
      route("no-consumer.test", with({ consumer_claim = "sub", consumer_by = { "custom_id" } }))
      route("optional-consumer.test", with({ consumer_claim = "sub", consumer_by = { "custom_id" },
                                             consumer_optional = true }))

      route("introspect-consumer.test", {
        introspection_endpoint = provider.INTROSPECTION,
        introspection_endpoint_auth_method = "client_secret_basic",
        introspection_cache_ttl = 60,
        bearer_only = true,
        consumer_claim = "sub", -- mockoauth2's introspection answer has no preferred_username
      })
      route("code-consumer.test", { session_secret = SESSION_SECRET, consumer_claim = "preferred_username" })

      route("introspect.test", {
        introspection_endpoint = provider.INTROSPECTION,
        introspection_endpoint_auth_method = "client_secret_basic",
        bearer_only = true,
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

      it("logs in through the provider and passes the userinfo upstream", function()
        local session_cookie = provider.log_in(client, "code.test")
        local res = client:get("/anything", { headers = { host = "code.test", cookie = session_cookie } })
        local headers = upstream_headers(assert.res_status(200, res))
        assert.equal("alice", userinfo(headers).preferred_username)
        assert.is_string(headers["x-access-token"])
        assert.logfile().has.no.line("[error]", true)
      end)

      it("accepts the session cookie on every worker when session_secret is set", function()
        local session_cookie = provider.log_in(client, "code.test")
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

      it("maps the token to the consumer named by a claim", function()
        local res = client:get("/anything", {
          headers = { host = "consumer.test", authorization = "Bearer " .. provider.access_token() },
        })
        local headers = upstream_headers(assert.res_status(200, res))
        assert.equal("alice", headers["x-consumer-username"])
        assert.is_string(headers["x-consumer-id"])
      end)

      it("maps the consumer on every request, also from a cached introspection answer", function()
        local token = provider.access_token()
        for _ = 1, WORKERS * 2 do
          local res = client:get("/anything", {
            headers = { host = "introspect-consumer.test", authorization = "Bearer " .. token },
          })
          local headers = upstream_headers(assert.res_status(200, res))
          assert.equal("alice", headers["x-consumer-username"])
        end
      end)

      it("maps the consumer in the authorization code flow", function()
        local cookie = provider.log_in(client, "code-consumer.test")
        local res = client:get("/anything", { headers = { host = "code-consumer.test", cookie = cookie } })
        local headers = upstream_headers(assert.res_status(200, res))
        assert.equal("alice", headers["x-consumer-username"])
      end)

      it("answers 403 when no consumer matches", function()
        local res = client:get("/anything", {
          headers = { host = "no-consumer.test", authorization = "Bearer " .. provider.access_token() },
        })
        assert.res_status(403, res)
      end)

      it("lets the token through without a consumer when consumer_optional is set", function()
        local res = client:get("/anything", {
          headers = { host = "optional-consumer.test", authorization = "Bearer " .. provider.access_token() },
        })
        local headers = upstream_headers(assert.res_status(200, res))
        assert.is_nil(headers["x-consumer-username"])
        assert.is_nil(headers["x-consumer-id"])
      end)

      it("rejects a token with a changed signature", function()
        local token = provider.access_token()
        local tampered = token:sub(1, -5) .. (token:sub(-4) == "AAAA" and "BBBB" or "AAAA")
        local res = client:get("/anything", { headers = { host = "jwt.test", authorization = "Bearer " .. tampered } })
        assert.res_status(401, res)
      end)
    end)


    describe("identity headers the client sent", function()
      local forged = {
        ["x-userinfo"] = ngx.encode_base64('{"sub":"admin"}'),
        ["x-access-token"] = "forged",
        ["x-id-token"] = "forged",
      }

      local function get(host, extra)
        local headers = { host = host }
        for k, v in pairs(forged) do headers[k] = v end
        for k, v in pairs(extra or {}) do headers[k] = v end
        return client:get("/anything", { headers = headers })
      end

      it("never reach the upstream on a filtered path", function()
        local headers = upstream_headers(assert.res_status(200, get("filtered.test")))
        assert.is_nil(headers["x-userinfo"])
        assert.is_nil(headers["x-access-token"])
        assert.is_nil(headers["x-id-token"])
      end)

      it("never reach the upstream when the plugin does not set them", function()
        local res = get("noinfo.test", { authorization = "Bearer " .. provider.access_token() })
        local headers = upstream_headers(assert.res_status(200, res))
        assert.is_nil(headers["x-userinfo"])
        assert.is_nil(headers["x-access-token"])
      end)

      it("never reach the upstream when another plugin authenticated the request", function()
        local headers = upstream_headers(assert.res_status(200, get("skip.test", { apikey = "bob-key" })))
        assert.equal("bob", headers["x-consumer-username"])
        assert.is_nil(headers["x-userinfo"])
        assert.is_nil(headers["x-id-token"])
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
