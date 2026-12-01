-- Counts the requests apip-oidc sends to the provider, per endpoint and flow.
-- apip-oidc caches provider data in kong.cache, so declaring
-- lua-resty-openidc's shared dicts must change nothing. Every provider
-- call goes through a logging proxy (Kong's http_mock) in front of the
-- mockoauth2 Pongo dependency. Host is passed through, so the provider names
-- the proxy as issuer and every endpoint it advertises is counted too.
--
-- Set PROVIDER_DELAY_MS to add latency to every provider response; the spec
-- then prints the mean time per proxied request.
local helpers = require "spec.helpers"
local http_mock = require "spec.helpers.http_mock"
local pl_path = require "pl.path"
local provider = require "spec.fixtures.mock_provider"


local PLUGIN_NAME = "apip-oidc"
local WORKERS = 4
local N = 20
local SESSION_SECRET = ngx.encode_base64("0123456789abcdef0123456789abcdef")
local DELAY_MS = tonumber(os.getenv("PROVIDER_DELAY_MS")) or 0
local DICTS = { "discovery", "jwks", "introspection", "jwt_verification" }

local TAP_PORT = helpers.get_available_port()
local TAP = "http://127.0.0.1:" .. TAP_PORT

local function base(issuer)
  return TAP .. "/" .. issuer
end

local function discovery(issuer)
  return base(issuer) .. "/.well-known/openid-configuration"
end


-- How the dicts reach nginx. Every variant must give the same counts.
local function include_file()
  local filename = pl_path.abspath(os.tmpname() .. ".conf")
  local fd = assert(io.open(filename, "w"))
  for _, name in ipairs(DICTS) do
    assert(fd:write("lua_shared_dict ", name, " 1m;\n"))
  end
  assert(fd:close())
  return filename
end

local VARIANTS = {
  { name = "dicts absent", conf = {} },
  { name = "dicts via nginx_http_lua_shared_dict", conf = {
    nginx_http_lua_shared_dict = table.concat(DICTS, " 1m; lua_shared_dict ") .. " 1m",
  } },
  { name = "dicts via nginx_http_include", conf = {
    nginx_http_include = include_file(),
  } },
}


local ENDPOINTS = {
  { "discovery", "/%.well%-known/openid%-configuration" },
  { "jwks", "/jwks" },
  { "token", "/token" },
  { "userinfo", "/userinfo" },
  { "introspect", "/introspect" },
  { "authorize", "/authorize" },
}

local function endpoint_of(uri)
  local path = uri:match("^[^?]*")
  for _, e in ipairs(ENDPOINTS) do
    if path:find(e[2] .. "$") then
      return e[1]
    end
  end
  return path
end

local function count(tap)
  local counts = {}
  for _, log in ipairs(tap:get_all_logs()) do
    local name = endpoint_of(log.req.uri)
    counts[name] = (counts[name] or 0) + 1
  end
  return counts
end

local function report(label, counts, elapsed)
  local parts = {}
  for name, n in pairs(counts) do
    parts[#parts + 1] = name .. "=" .. n
  end
  table.sort(parts)
  print(string.format("[provider requests] %s: %s%s", label, table.concat(parts, " "),
    elapsed and string.format(" (%.1f ms per request)", elapsed) or ""))
end



-- helpers.make_yaml_file() inherits database=off from an earlier Kong start
-- in the same file, and the export then refuses to run.
local function export_yaml()
  local filename = os.tmpname() .. ".yml"
  assert(helpers.kong_exec("config db_export --conf " .. helpers.test_conf_path .. " " .. filename,
    { database = "postgres", plugins = "bundled," .. PLUGIN_NAME }))
  return filename
end

for _, strategy in helpers.all_strategies() do if strategy ~= "cassandra" then
  for _, variant in ipairs(VARIANTS) do
  describe(PLUGIN_NAME .. ": provider requests, " .. variant.name .. " [#" .. strategy .. "]", function()
    local tap

    local function label(flow)
      return strategy .. ", " .. variant.name .. ", " .. flow
    end

    -- N requests, each on a new connection so they spread across workers.
    local function proxy_n(headers)
      ngx.update_time()
      local started = ngx.now()
      for _ = 1, N do
        local c = helpers.proxy_client()
        local res = c:get("/anything", { headers = headers })
        assert.res_status(200, res)
        c:close()
      end
      ngx.update_time()
      return (ngx.now() - started) * 1000 / N
    end

    lazy_setup(function()
      tap = http_mock.new(TAP_PORT, {
        ["/"] = {
          directives = "proxy_pass http://mockoauth2:8080; proxy_set_header Host $http_host;",
          access = DELAY_MS > 0 and ("ngx.sleep(" .. DELAY_MS / 1000 .. ")") or nil,
        },
      }, { prefix = "servroot_tap", log_opts = { req = true } })
      assert(tap:start())

      local bp = helpers.get_db_utils(strategy == "off" and "postgres" or strategy, nil, { PLUGIN_NAME })

      local function route(host, config)
        local r = bp.routes:insert({ hosts = { host } })
        local conf = { client_id = provider.CLIENT_ID, client_secret = provider.CLIENT_SECRET, redirect_uri = "/cb" }
        for k, v in pairs(config) do conf[k] = v end
        bp.plugins:insert { name = PLUGIN_NAME, route = { id = r.id }, config = conf }
      end

      route("code.test", { discovery = discovery("count-code"), session_secret = SESSION_SECRET })
      route("jwt.test", {
        discovery = discovery("count-jwt"),
        bearer_jwt_auth_enable = true,
        unauth_action = "deny",
      })
      route("introspect.test", {
        discovery = discovery("count-introspect"),
        introspection_endpoint = base("count-introspect") .. "/introspect",
        introspection_endpoint_auth_method = "client_secret_basic",
        bearer_only = true,
      })
      route("introspect-cached.test", {
        discovery = discovery("count-introspect"),
        introspection_endpoint = base("count-introspect") .. "/introspect",
        introspection_endpoint_auth_method = "client_secret_basic",
        introspection_cache_ttl = 60,
        bearer_only = true,
      })

      local conf = {
        database   = strategy,
        nginx_conf = "spec/fixtures/custom_nginx.template",
        plugins = "bundled," .. PLUGIN_NAME,
        declarative_config = strategy == "off" and export_yaml() or nil,
        nginx_worker_processes = WORKERS,
      }
      for k, v in pairs(variant.conf) do conf[k] = v end
      assert(helpers.start_kong(conf))
    end)

    lazy_teardown(function()
      helpers.stop_kong(nil, true)
      if tap then tap:stop() end
    end)


    it("authorization code flow", function()
      local client = helpers.proxy_client()
      tap:clean()
      local cookie = provider.log_in(client, "code.test", base("count-code"))
      client:close()
      local login = count(tap)
      report(label("code, first login"), login)

      tap:clean()
      local elapsed = proxy_n({ host = "code.test", cookie = cookie })
      local session = count(tap)
      report(label("code, " .. N .. " requests with the session"), session, elapsed)

      -- The browser's authorize request is not Kong's.
      assert.equal(1, login.authorize)
      assert.equal(1, login.discovery)
      assert.equal(1, login.token)
      assert.equal(1, login.jwks)
      assert.equal(1, login.userinfo)
      assert.same({}, session)
    end)

    it("bearer JWT", function()
      local token = provider.access_token(base("count-jwt"))
      tap:clean()
      local elapsed = proxy_n({ host = "jwt.test", authorization = "Bearer " .. token })
      local counts = count(tap)
      report(label("bearer JWT, " .. N .. " requests"), counts, elapsed)

      assert.equal(1, counts.discovery)
      assert.equal(1, counts.jwks)
    end)

    it("introspection", function()
      local token = provider.access_token(base("count-introspect"))
      tap:clean()
      local elapsed = proxy_n({ host = "introspect.test", authorization = "Bearer " .. token })
      local counts = count(tap)
      report(label("introspection, " .. N .. " requests"), counts, elapsed)

      -- introspection_cache_ttl defaults to 0: every request asks the provider.
      assert.equal(N, counts.introspect)
      assert.is_nil(counts.discovery)
    end)

    it("introspection with introspection_cache_ttl", function()
      local token = provider.access_token(base("count-introspect"))
      tap:clean()
      local elapsed = proxy_n({ host = "introspect-cached.test", authorization = "Bearer " .. token })
      local counts = count(tap)
      report(label("cached introspection, " .. N .. " requests"), counts, elapsed)

      assert.equal(1, counts.introspect)
      assert.is_nil(counts.discovery)
    end)
  end)
  end
end end
