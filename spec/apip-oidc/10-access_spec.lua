local helpers = require "spec.helpers"


local PLUGIN_NAME = "apip-oidc"


for _, strategy in helpers.all_strategies() do if strategy ~= "cassandra" then
  describe(PLUGIN_NAME .. ": (access) [#" .. strategy .. "]", function()
    local client

    lazy_setup(function()
      local bp = helpers.get_db_utils(strategy == "off" and "postgres" or strategy, nil, { PLUGIN_NAME })

      local route = bp.routes:insert({ hosts = { "oidc.test" } })
      bp.plugins:insert {
        name = PLUGIN_NAME,
        route = { id = route.id },
        config = {
          client_id = "kong",
          client_secret = "secret",
          redirect_uri = "/cb",
          -- never fetched: no request below reaches discovery
          discovery = "https://idp.invalid/.well-known/openid-configuration",
          unauth_action = "deny",
          filters = "^/anything",
        },
      }

      assert(helpers.start_kong({
        database   = strategy,
        nginx_conf = "spec/fixtures/custom_nginx.template",
        plugins = "bundled," .. PLUGIN_NAME,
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


    it("lets a filtered path through without authentication", function()
      local res = client:get("/anything", { headers = { host = "oidc.test" } })
      assert.res_status(200, res)
    end)

    it("answers 401 to a request without a session when unauth_action is deny", function()
      local res = client:get("/request", { headers = { host = "oidc.test" } })
      assert.res_status(401, res)
      assert.logfile().has.no.line("[error]", true)
    end)
  end)
end end
