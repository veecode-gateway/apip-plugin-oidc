local helpers = require "spec.helpers"
local cjson = require "cjson"


local OIDC = "apip-oidc"
local ACL = "apip-oidc-acl"

-- What an attacker would put in the header upstream's oidc-acl trusted.
local SPOOFED_USERINFO = ngx.encode_base64(cjson.encode({ realm_access = { roles = { "admin" } } }))


for _, strategy in helpers.all_strategies() do if strategy ~= "cassandra" then
  describe("apip-oidc with apip-oidc-acl [#" .. strategy .. "]", function()
    local client

    lazy_setup(function()
      local bp = helpers.get_db_utils(strategy == "off" and "postgres" or strategy, nil, { OIDC, ACL })
      local kong_url = "http://127.0.0.1:" .. helpers.get_proxy_port(false)

      -- Introspection endpoints served by Kong itself.
      local function stub(path, answer)
        local route = bp.routes:insert({ paths = { path } })
        bp.plugins:insert {
          name = "request-termination",
          route = { id = route.id },
          config = { status_code = 200, content_type = "application/json", body = cjson.encode(answer) },
        }
      end
      stub("/introspect/user", { active = true, sub = "alice", realm_access = { roles = { "user" } } })
      stub("/introspect/inactive", { active = false })

      local function protected(host, introspect_path, acl_config, oidc_extra)
        local route = bp.routes:insert({ hosts = { host } })
        local oidc_config = {
          client_id = "kong",
          client_secret = "secret",
          redirect_uri = "/cb",
          discovery = "https://idp.invalid/.well-known/openid-configuration",
          introspection_endpoint = kong_url .. introspect_path,
          introspection_endpoint_auth_method = "client_secret_post",
          bearer_only = true,
        }
        for k, val in pairs(oidc_extra or {}) do oidc_config[k] = val end
        bp.plugins:insert { name = OIDC, route = { id = route.id }, config = oidc_config }
        bp.plugins:insert { name = ACL, route = { id = route.id }, config = acl_config }
      end
      protected("allow.test", "/introspect/user", { whitelist = { "user" } })
      protected("deny.test", "/introspect/user", { whitelist = { "admin" } })
      protected("blacklist.test", "/introspect/user", { blacklist = { "user" } })
      protected("inactive.test", "/introspect/inactive", { whitelist = { "user" } })
      protected("filtered.test", "/introspect/user", { whitelist = { "admin" } }, { filters = "^/" })

      assert(helpers.start_kong({
        database   = strategy,
        nginx_conf = "spec/fixtures/custom_nginx.template",
        plugins = "bundled," .. OIDC .. "," .. ACL,
        declarative_config = strategy == "off" and helpers.make_yaml_file() or nil,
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

    local function get(host, headers)
      headers = headers or {}
      headers.host = host
      return client:get("/request", { headers = headers })
    end


    it("allows a token whose roles are in the whitelist", function()
      local res = get("allow.test", { authorization = "Bearer token" })
      assert.res_status(200, res)
      assert.logfile().has.no.line("[error]", true)
    end)

    it("denies a token whose roles are not in the whitelist", function()
      local res = get("deny.test", { authorization = "Bearer token" })
      local body = assert.res_status(403, res)
      assert.same({ message = "You cannot consume this service" }, cjson.decode(body))
    end)

    it("denies a token whose role is in the blacklist", function()
      assert.res_status(403, get("blacklist.test", { authorization = "Bearer token" }))
    end)

    it("rejects an inactive token before the ACL", function()
      assert.res_status(401, get("inactive.test", { authorization = "Bearer token" }))
    end)

    it("ignores a spoofed userinfo header next to a valid token", function()
      local res = get("deny.test", { authorization = "Bearer token", ["x-userinfo"] = SPOOFED_USERINFO })
      assert.res_status(403, res)
    end)

    it("denies a spoofed userinfo header on a path apip-oidc does not authenticate", function()
      -- upstream's oidc-acl let this request through
      local res = get("filtered.test", { ["x-userinfo"] = SPOOFED_USERINFO })
      assert.res_status(403, res)
    end)
  end)
end end
