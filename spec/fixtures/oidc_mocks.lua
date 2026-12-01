-- Replaces the ngx and kong globals and resty.openidc with recorders, so the
-- handler can run outside a request. Ported from upstream's
-- test/unit/mockable_case.lua.
local M = {}

local saved

-- kong.response.error and exit end the request in Kong; the mocks raise this instead.
local EXIT = {}

function M.setup()
  saved = { ngx = _G.ngx, kong = _G.kong }
  local state = { logs = {}, headers = {}, cleared = {}, openidc = {
    get_discovery_doc = function() return {} end,
  } }

  _G.ngx = {
    DEBUG = "debug",
    ERR = "error",
    HTTP_UNAUTHORIZED = 401,
    HTTP_FORBIDDEN = 403,
    HTTP_INTERNAL_SERVER_ERROR = 500,
    ctx = {},
    header = {},
    var = { request_uri = "/", uri = "/" },
    req = {
      get_uri_args = function() end,
      get_headers = function() return {} end,
    },
    log = function(...)
      state.logs[#state.logs + 1] = table.concat({ ... }, " ")
    end,
    redirect = function(path) state.redirected_to = path end,
    encode_base64 = function() return "eyJzdWIiOiJzdWIifQ==" end,
    decode_base64 = saved.ngx.decode_base64,
  }

  _G.kong = {
    client = {
      authenticate = function(consumer, credential)
        ngx.ctx.authenticated_consumer = consumer
        ngx.ctx.authenticated_credential = credential
      end,
      get_credential = function() return nil end,
    },
    service = {
      request = {
        clear_header = function(name)
          state.cleared[name] = true
          state.headers[name] = nil
        end,
        set_header = function(name, value) state.headers[name] = value end,
      },
    },
    response = {
      error = function(status)
        ngx.status = status
        error(EXIT)
      end,
      exit = function(status, body)
        ngx.status = status
        state.exit_body = body
        error(EXIT)
      end,
    },
    log = { err = function() end },
    ctx = { shared = {} },
  }

  package.loaded["resty.openidc"] = nil
  package.preload["resty.openidc"] = function() return state.openidc end

  function state.log_contains(str)
    return table.concat(state.logs, "//"):find(str, 1, true) ~= nil
  end

  return state
end

function M.teardown()
  _G.ngx = saved.ngx
  _G.kong = saved.kong
  package.loaded["resty.openidc"] = nil
  package.preload["resty.openidc"] = nil
end

-- Schema defaults the handler relies on, with every cache off.
local DEFAULTS = {
  discovery = "https://idp.test/.well-known/openid-configuration",
  discovery_cache_ttl = 0,
  jwks_cache_ttl = 0,
  jwks_refresh_min_interval = 30,
  introspection_cache_ttl = 0,
  ssl_verify = true,
  unauth_action = "auth",
}

function M.access(handler, conf)
  for k, v in pairs(DEFAULTS) do
    if conf[k] == nil then
      conf[k] = v
    end
  end
  local ok, err = pcall(handler.access, handler, conf)
  if not ok and err ~= EXIT then
    error(err, 0)
  end
end

function M.bearer(token)
  ngx.req.get_headers = function() return { Authorization = "Bearer " .. token } end
end

return M
