-- Key rotation, unknown key ids and cross-route checks for bearer JWTs, whose
-- keys apip-oidc caches in kong.cache. Declaring lua-resty-openidc's shared
-- dicts must change nothing. Runs against two fake providers served by Kong's
-- http_mock, whose JWKS the spec rewrites between requests. Tokens are signed
-- here.
local helpers = require "spec.helpers"
local http_mock = require "spec.helpers.http_mock"
local pkey = require "resty.openssl.pkey"
local jwt = require "resty.jwt"
local cjson = require "cjson"


local PLUGIN_NAME = "apip-oidc"
local WORKERS = 4
local N = 10
local DICTS = { "discovery", "jwks", "introspection", "jwt_verification" }

local PORT = helpers.get_available_port()
local P1 = "http://127.0.0.1:" .. PORT .. "/p1"
local P2 = "http://127.0.0.1:" .. PORT .. "/p2"
local JWKS_FILES = { p1 = os.tmpname(), p2 = os.tmpname() }

local VARIANTS = {
  { name = "dicts absent", conf = {} },
  { name = "dicts declared", conf = {
    nginx_http_lua_shared_dict = table.concat(DICTS, " 1m; lua_shared_dict ") .. " 1m",
  } },
}


local function b64url(s)
  return (ngx.encode_base64(s):gsub("+", "-"):gsub("/", "_"):gsub("=", ""))
end

local function new_key(kid)
  local key = assert(pkey.new({ type = "RSA", bits = 2048 }))
  local params = assert(key:get_parameters())
  return {
    kid = kid,
    pem = assert(key:tostring("private", "PEM")),
    jwk = { kty = "RSA", use = "sig", alg = "RS256", kid = kid,
            n = b64url(params.n:to_binary()), e = b64url(params.e:to_binary()) },
  }
end

local KEYS = { a = new_key("key-a"), b = new_key("key-b"), c = new_key("key-c") }

local function publish(provider, ...)
  local keys = {}
  for i, k in ipairs({ ... }) do keys[i] = k.jwk end
  local fd = assert(io.open(JWKS_FILES[provider], "w"))
  assert(fd:write(cjson.encode({ keys = keys })))
  assert(fd:close())
  -- os.tmpname() creates the file 0600; the mock's nginx workers run as another user.
  assert(os.execute("chmod 644 " .. JWKS_FILES[provider]))
end

local function token(key, iss, kid)
  ngx.update_time()
  local now = ngx.time()
  return jwt:sign(key.pem, {
    header = { typ = "JWT", alg = "RS256", kid = kid or key.kid },
    payload = { iss = iss, sub = "alice", aud = { "kong" }, iat = now, exp = now + 300,
                jti = b64url(require("resty.random").bytes(12)) },
  })
end


local function provider_routes()
  local routes = {}
  for name, iss in pairs({ p1 = P1, p2 = P2 }) do
    local doc = cjson.encode({ issuer = iss, jwks_uri = iss .. "/jwks" })
    routes["= /" .. name .. "/.well-known/openid-configuration"] = {
      access = string.format("ngx.header.content_type = 'application/json' ngx.print(%q) ngx.exit(200)", doc),
    }
    routes["= /" .. name .. "/jwks"] = {
      access = string.format([[
        local fd = io.open(%q) local body = fd:read("*a") fd:close()
        ngx.header.content_type = 'application/json' ngx.print(body) ngx.exit(200)]], JWKS_FILES[name]),
    }
  end
  return routes
end

local function count(mock)
  local counts = {}
  for _, log in ipairs(mock:get_all_logs()) do
    local name = log.req.uri:match("/(p%d)/") .. (log.req.uri:find("jwks$") and " jwks" or " discovery")
    counts[name] = (counts[name] or 0) + 1
  end
  return counts
end

local function report(label, counts)
  local parts = {}
  for name, n in pairs(counts) do parts[#parts + 1] = name .. "=" .. n end
  table.sort(parts)
  print(string.format("[provider requests] %s: %s", label, table.concat(parts, " ")))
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
  describe(PLUGIN_NAME .. ": provider keys, " .. variant.name .. " [#" .. strategy .. "]", function()
    local mock

    local function label(case)
      return strategy .. ", " .. variant.name .. ", " .. case
    end

    local function get(host, bearer)
      local c = helpers.proxy_client()
      local res = c:get("/anything", { headers = { host = host, authorization = "Bearer " .. bearer } })
      local status = res.status
      res:read_body()
      c:close()
      return status
    end

    lazy_setup(function()
      publish("p1", KEYS.a)
      publish("p2", KEYS.c)
      mock = http_mock.new(PORT, provider_routes(), { prefix = "servroot_provider", log_opts = { req = true } })
      assert(mock:start())

      local bp = helpers.get_db_utils(strategy == "off" and "postgres" or strategy, nil, { PLUGIN_NAME })
      local function route(host, discovery, auds, extra)
        local r = bp.routes:insert({ hosts = { host } })
        local config = {
          client_id = "kong",
          client_secret = "secret",
          discovery = discovery .. "/.well-known/openid-configuration",
          bearer_jwt_auth_enable = true,
          bearer_jwt_auth_allowed_auds = auds,
          unauth_action = "deny",
        }
        for k, v in pairs(extra or {}) do config[k] = v end
        bp.plugins:insert { name = PLUGIN_NAME, route = { id = r.id }, config = config }
      end
      -- Routes on one provider share its cached keys.
      route("a.test", P1, { "kong" }, { jwks_refresh_min_interval = 1 })
      route("default.test", P1, { "kong" })
      route("other-aud.test", P1, { "other" })
      route("other-provider.test", P2, { "kong" }, { jwks_cache_ttl = 2 })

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
      if mock then mock:stop() end
    end)

    after_each(function()
      publish("p1", KEYS.a)
      publish("p2", KEYS.c)
    end)


    it("accepts a token signed with a key added after the JWKS was cached", function()
      assert.equal(200, get("a.test", token(KEYS.a, P1)))
      publish("p1", KEYS.a, KEYS.b)
      ngx.sleep(1.1) -- a.test's jwks_refresh_min_interval
      mock:clean()
      assert.equal(200, get("a.test", token(KEYS.b, P1)))
      local counts = count(mock)
      report(label("first token with a new kid"), counts)
      assert.equal(1, counts["p1 jwks"])
      assert.is_nil(counts["p1 discovery"])
    end)

    it("keeps accepting a removed key until jwks_cache_ttl, then refuses it", function()
      assert.equal(200, get("other-provider.test", token(KEYS.c, P2)))
      publish("p2", KEYS.b)
      mock:clean()
      local status = get("other-provider.test", token(KEYS.c, P2))
      report(label("token signed with a removed key, status " .. status), count(mock))
      assert.equal(200, status)
      assert.same({}, count(mock))

      ngx.sleep(2.1) -- other-provider.test's jwks_cache_ttl
      assert.equal(401, get("other-provider.test", token(KEYS.c, P2)))
      assert.equal(1, count(mock)["p2 jwks"])
    end)

    it("fetches the JWKS at most once per jwks_refresh_min_interval for unknown kids", function()
      local stranger = new_key("unknown")
      assert.equal(200, get("default.test", token(KEYS.a, P1)))
      mock:clean()
      for i = 1, N do
        assert.equal(401, get("default.test", token(stranger, P1, "unknown-" .. i)))
      end
      local counts = count(mock)
      report(label(N .. " tokens with unknown kids"), counts)
      assert.is_true((counts["p1 jwks"] or 0) <= 1)
      assert.is_nil(counts["p1 discovery"])
    end)

    it("fetches the JWKS at most once per jwks_refresh_min_interval while the fetch fails", function()
      local stranger = new_key("unknown")
      assert.equal(200, get("a.test", token(KEYS.a, P1)))
      local fd = assert(io.open(JWKS_FILES.p1, "w"))
      assert(fd:write("not json"))
      assert(fd:close())
      ngx.sleep(1.1) -- a.test's jwks_refresh_min_interval
      mock:clean()
      for i = 1, N do
        assert.equal(401, get("a.test", token(stranger, P1, "failing-" .. i)))
      end
      local counts = count(mock)
      report(label(N .. " tokens with unknown kids, JWKS failing"), counts)
      assert.equal(1, counts["p1 jwks"])
      -- the cached keys still work
      assert.equal(200, get("a.test", token(KEYS.a, P1)))
    end)

    -- openidc 1.8.0's jwt_verification cache would answer for any route; the
    -- plugin turns it off.
    it("checks audience and provider on every request, whatever dicts are declared", function()
      local t = token(KEYS.a, P1)
      assert.equal(200, get("a.test", t))
      local other_aud = get("other-aud.test", t)
      local other_provider = get("other-provider.test", t)
      print(string.format("[jwt_verification] %s: same token on a route with another audience: %d,"
        .. " on a route with another provider: %d", label("cross-route"), other_aud, other_provider))
      assert.equal(401, other_aud)
      assert.equal(401, other_provider)
    end)
  end)
  end
end end
