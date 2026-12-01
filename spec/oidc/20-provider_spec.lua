-- apip-oidc-acl on the claims of a token from a real OpenID provider (the
-- mockoauth2 Pongo dependency; its tokens carry realm_access.roles = user).
local helpers = require "spec.helpers"
local provider = require "spec.fixtures.mock_provider"


for _, strategy in helpers.all_strategies() do if strategy ~= "cassandra" then
  describe("apip-oidc with apip-oidc-acl: (provider) [#" .. strategy .. "]", function()
    local client

    lazy_setup(function()
      local bp = helpers.get_db_utils(strategy == "off" and "postgres" or strategy, nil, { "apip-oidc", "apip-oidc-acl" })

      local function route(host, acl_config)
        local r = bp.routes:insert({ hosts = { host } })
        bp.plugins:insert { name = "apip-oidc", route = { id = r.id }, config = {
          client_id = provider.CLIENT_ID,
          client_secret = provider.CLIENT_SECRET,
          redirect_uri = "/cb",
          discovery = provider.DISCOVERY,
          bearer_jwt_auth_enable = true,
          unauth_action = "deny",
        } }
        bp.plugins:insert { name = "apip-oidc-acl", route = { id = r.id }, config = acl_config }
      end
      route("users.test", { whitelist = { "user" } })
      route("admins.test", { whitelist = { "admin" } })

      assert(helpers.start_kong({
        database   = strategy,
        nginx_conf = "spec/fixtures/custom_nginx.template",
        plugins = "bundled,apip-oidc,apip-oidc-acl",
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

    it("allows a token whose realm role is in the whitelist", function()
      local res = client:get("/anything", {
        headers = { host = "users.test", authorization = "Bearer " .. provider.access_token() },
      })
      assert.res_status(200, res)
    end)

    it("denies a token whose realm role is not in the whitelist", function()
      local res = client:get("/anything", {
        headers = { host = "admins.test", authorization = "Bearer " .. provider.access_token() },
      })
      assert.res_status(403, res)
    end)
  end)
end end
