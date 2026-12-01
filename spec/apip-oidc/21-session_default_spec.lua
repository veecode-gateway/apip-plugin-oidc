-- Without a session_secret in the configuration, the login session must still
-- work on every worker: the schema's random default is stored with the
-- configuration. Runs against the mockoauth2 Pongo dependency.
local helpers = require "spec.helpers"
local provider = require "spec.fixtures.mock_provider"


local PLUGIN_NAME = "apip-oidc"
local WORKERS = 4
local HOST = "default-secret.test"


local function declarative_config()
  -- Written by hand, not exported from the database, so Kong fills in the
  -- default when it loads the file, as it does in production.
  -- (helpers.make_yaml_file would unindent the YAML.)
  local filename = os.tmpname() .. ".yml"
  local fd = assert(io.open(filename, "w"))
  assert(fd:write(string.format([[
_format_version: "3.0"
services:
- name: upstream
  protocol: http
  host: %s
  port: %d
  routes:
  - name: default-secret
    hosts: ["%s"]
    plugins:
    - name: %s
      config:
        client_id: %s
        client_secret: %s
        redirect_uri: /cb
        discovery: %s
]], helpers.mock_upstream_host, helpers.mock_upstream_port, HOST, PLUGIN_NAME,
    provider.CLIENT_ID, provider.CLIENT_SECRET, provider.DISCOVERY)))
  assert(fd:close())
  return filename
end


for _, strategy in helpers.all_strategies() do if strategy ~= "cassandra" then
  describe(PLUGIN_NAME .. ": (session without session_secret) [#" .. strategy .. "]", function()

    lazy_setup(function()
      local bp = helpers.get_db_utils(strategy == "off" and "postgres" or strategy, nil, { PLUGIN_NAME })
      if strategy ~= "off" then
        local route = bp.routes:insert({ hosts = { HOST } })
        bp.plugins:insert { name = PLUGIN_NAME, route = { id = route.id }, config = {
          client_id = provider.CLIENT_ID,
          client_secret = provider.CLIENT_SECRET,
          redirect_uri = "/cb",
          discovery = provider.DISCOVERY,
        } }
      end

      assert(helpers.start_kong({
        database   = strategy,
        nginx_conf = "spec/fixtures/custom_nginx.template",
        plugins = "bundled," .. PLUGIN_NAME,
        declarative_config = strategy == "off" and declarative_config() or nil,
        nginx_worker_processes = WORKERS,
      }))
    end)

    lazy_teardown(function()
      helpers.stop_kong(nil, true)
    end)

    it("accepts the session cookie on every worker", function()
      local client = helpers.proxy_client()
      local session_cookie = provider.log_in(client, HOST)
      client:close()
      for _ = 1, WORKERS * 5 do
        client = helpers.proxy_client()
        local res = client:get("/anything", { headers = { host = HOST, cookie = session_cookie } })
        assert.res_status(200, res)
        client:close()
      end
    end)
  end)
end end
