-- Session storage, logout and token refresh in the authorization code flow,
-- against the mockoauth2 and redis Pongo dependencies.
local helpers = require "spec.helpers"
local cjson = require "cjson"
local provider = require "spec.fixtures.mock_provider"


local PLUGIN_NAME = "apip-oidc"
local WORKERS = 4
local SHORT = "http://mockoauth2:8080/short"


local function get(host, cookie)
  local client = helpers.proxy_client()
  local res = client:get("/anything", { headers = { host = host, cookie = cookie } })
  local body = res:read_body()
  client:close()
  return res, body
end

local function log_in(host, base)
  local client = helpers.proxy_client()
  local cookie = provider.log_in(client, host, base)
  client:close()
  return cookie
end

local function log_out(host, cookie)
  local client = helpers.proxy_client()
  local res = client:get("/logout", { headers = { host = host, cookie = cookie } })
  res:read_body()
  client:close()
  return res
end


for _, strategy in helpers.all_strategies() do if strategy ~= "cassandra" then
  describe(PLUGIN_NAME .. ": (session storage) [#" .. strategy .. "]", function()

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

      route("cookie.test", {})
      route("shm.test", { session_storage = "shm", session_shm_zone = "apip_oidc_sessions" })
      route("redis.test", { session_storage = "redis", session_redis_host = helpers.redis_host,
                            session_redis_prefix = "apip-oidc-spec" })
      route("refresh.test", { discovery = SHORT .. "/.well-known/openid-configuration",
                              session_storage = "shm", session_shm_zone = "apip_oidc_sessions" })

      assert(helpers.start_kong({
        database   = strategy,
        nginx_conf = "spec/fixtures/custom_nginx.template",
        plugins = "bundled," .. PLUGIN_NAME,
        declarative_config = strategy == "off" and helpers.make_yaml_file() or nil,
        nginx_worker_processes = WORKERS,
        nginx_http_lua_shared_dict = "apip_oidc_sessions 1m",
      }))
    end)

    lazy_teardown(function()
      helpers.stop_kong(nil, true)
    end)


    for _, host in ipairs({ "shm.test", "redis.test" }) do
      describe(host:match("^%w+") .. " storage", function()

        it("keeps only a session id in the cookie, valid on every worker", function()
          local cookie = log_in(host)
          assert.is_true(#cookie < 200, cookie)
          for _ = 1, WORKERS * 3 do
            local res = get(host, cookie)
            assert.equal(200, res.status)
          end
        end)

        it("revokes the session on logout", function()
          local cookie = log_in(host)
          assert.equal(200, get(host, cookie).status)

          local res = log_out(host, cookie)
          assert.equal(302, res.status)
          assert.equal("/", res.headers["Location"]) -- redirect_after_logout_uri

          res = get(host, cookie)
          assert.equal(302, res.status)
          assert.matches("/authorize?", res.headers["Location"], 1, true)
        end)
      end)
    end

    describe("cookie storage", function()
      it("logs out to redirect_after_logout_uri", function()
        local cookie = log_in("cookie.test")
        local res = log_out("cookie.test", cookie)
        assert.equal(302, res.status)
        assert.equal("/", res.headers["Location"])
      end)
    end)

    describe("token refresh", function()
      it("renews an expired access token with the refresh token", function()
        local cookie = log_in("refresh.test", SHORT)
        local res, body = get("refresh.test", cookie)
        assert.equal(200, res.status)
        local first = cjson.decode(body).headers["x-access-token"]
        assert.is_string(first)

        ngx.sleep(3) -- the short issuer's tokens last 2 s
        res, body = get("refresh.test", cookie)
        assert.equal(200, res.status)
        local second = cjson.decode(body).headers["x-access-token"]
        assert.is_string(second)
        assert.not_equal(first, second)
      end)
    end)
  end)
end end
