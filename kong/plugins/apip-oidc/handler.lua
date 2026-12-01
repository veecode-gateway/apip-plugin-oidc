local OidcHandler = {
    VERSION = "1.3.0",
    PRIORITY = 1000,
}
local utils = require("kong.plugins.apip-oidc.utils")
local filter = require("kong.plugins.apip-oidc.filter")
local session = require("kong.plugins.apip-oidc.session")
local cache = require("kong.plugins.apip-oidc.cache")
local consumer = require("kong.plugins.apip-oidc.consumer")


-- Points opts at the cached discovery document and, for the bearer token, the
-- cached key that signed it, so openidc fetches neither.
local function use_cached_keys(oidcConfig, opts)
  local doc, err = cache.discovery(oidcConfig)
  if not doc then
    return nil, err
  end
  opts.discovery = doc
  local token = utils.bearer_token()
  if token and doc.jwks_uri then
    local pem
    pem, err = cache.public_key(oidcConfig, doc.jwks_uri, token)
    if not pem then
      return nil, err
    end
    opts.public_key = pem
  end
  return opts
end


-- Whether openidc.authenticate will need the discovery document: to redirect
-- to the provider, on the callback, or on logout. A request with a session
-- cookie needs it only to renew tokens, and openidc then fetches it itself,
-- so a provider outage does not slow down users who are logged in.
local function needs_discovery(oidcConfig)
  local path = ngx.var.uri
  local callback = oidcConfig.redirect_uri
  if callback then
    callback = callback:match("^https?://[^/]+(/[^?#]*)") or callback:match("^[^?#]*")
  end
  if path == callback or path == oidcConfig.logout_path then
    return true
  end
  return ngx.var.cookie_session == nil and oidcConfig.unauth_action == "auth"
end

local function make_oidc(oidcConfig, session_opts)
  ngx.log(ngx.DEBUG, "OidcHandler calling authenticate, requested path: " .. ngx.var.request_uri)
  local doc, err
  if needs_discovery(oidcConfig) then
    doc, err = cache.discovery(oidcConfig)
    if err then
      kong.log.err("Discovery document retrieval failed: ", err)
    end
  else
    doc = cache.cached_discovery(oidcConfig)
  end
  if doc then
    oidcConfig.discovery = doc
  end
  local res
  res, err = require("resty.openidc").authenticate(oidcConfig, ngx.var.request_uri,
                                                          oidcConfig.unauth_action, session_opts)

  if err then
    if err == 'unauthorized request' then
      return kong.response.error(ngx.HTTP_UNAUTHORIZED)
    else
      if oidcConfig.recovery_page_path then
    	  ngx.log(ngx.DEBUG, "Redirecting to recovery page: " .. oidcConfig.recovery_page_path)
        ngx.redirect(oidcConfig.recovery_page_path)
      end
      return kong.response.error(ngx.HTTP_INTERNAL_SERVER_ERROR)
    end
  end
  return res
end

local function introspect(oidcConfig)
  if utils.has_bearer_access_token() or oidcConfig.bearer_only then
    local res, err
    if oidcConfig.use_jwks then
      -- A copy: the code flow may run next with oidcConfig, and must not
      -- verify the ID token with the bearer token's key.
      local opts = {}
      for k, v in pairs(oidcConfig) do opts[k] = v end
      opts, err = use_cached_keys(oidcConfig, opts)
      if opts then
        res, err = require("resty.openidc").bearer_jwt_verify(opts)
      end
    else
      res, err = cache.introspect(oidcConfig, utils.bearer_token())
      -- openidc 1.8.0 accepts any truthy "active", such as the string "false";
      -- 1.9.3 requires the boolean true.
      if not err and (type(res) ~= "table" or res.active ~= true) then
        err = "invalid token"
      end
    end
    if err then
      if oidcConfig.bearer_only then
        ngx.header["WWW-Authenticate"] = 'Bearer realm="' .. oidcConfig.realm .. '",error="' .. err .. '"'
        return kong.response.error(ngx.HTTP_UNAUTHORIZED)
      end
      return nil
    end
    if oidcConfig.validate_scope then
      local validScope = false
      if res.scope then
        for scope in res.scope:gmatch("([^ ]+)") do
          if scope == oidcConfig.scope then
            validScope = true
            break
          end
        end
      end
      if not validScope then
        kong.log.err("Scope validation failed")
        return kong.response.error(ngx.HTTP_FORBIDDEN)
      end
    end
    ngx.log(ngx.DEBUG, "OidcHandler introspect succeeded, requested path: " .. ngx.var.request_uri)
    return res
  end
  return nil
end

local function verify_bearer_jwt(oidcConfig)
  if not utils.has_bearer_access_token() then
    return nil
  end
  -- setup controlled configuration for bearer_jwt_verify
  local opts, err = use_cached_keys(oidcConfig, {
    accept_none_alg = false,
    accept_unsupported_alg = false,
    token_signing_alg_values_expected = oidcConfig.bearer_jwt_auth_signing_algs,
    timeout = oidcConfig.timeout,
    ssl_verify = oidcConfig.ssl_verify,
    jwt_verification_cache_ignore = true,
  })
  if not opts then
    kong.log.err('Bearer JWT verify failed: ', err)
    return nil
  end
  local discovery_doc = opts.discovery

  local allowed_auds = oidcConfig.bearer_jwt_auth_allowed_auds or oidcConfig.client_id

  local jwt_validators = require "resty.jwt-validators"
  jwt_validators.set_system_leeway(120)
  local claim_spec = {
    -- mandatory for id token: iss, sub, aud, exp, iat
    iss = jwt_validators.equals(discovery_doc.issuer),
    sub = jwt_validators.required(),
    aud = function(val) return utils.has_common_item(val, allowed_auds) end,
    exp = jwt_validators.is_not_expired(),
    iat = jwt_validators.required(),
    -- optional validations
    nbf = jwt_validators.opt_is_not_before(),
  }

  local json
  json, err = require("resty.openidc").bearer_jwt_verify(opts, claim_spec)
  if err then
    kong.log.err('Bearer JWT verify failed: ' .. err)
    return nil
  end

  return json
end

-- Sets the credential and, with consumer_claim, the consumer. Without a
-- matching consumer the request gets 403, unless consumer_optional is set.
local function set_credentials(oidcConfig, claims)
  local found, err = consumer.find(oidcConfig, claims)
  if err then
    kong.log.err("Consumer lookup failed: ", err)
    return kong.response.error(ngx.HTTP_INTERNAL_SERVER_ERROR)
  end
  if oidcConfig.consumer_claim and not found and not oidcConfig.consumer_optional then
    return kong.response.error(ngx.HTTP_FORBIDDEN)
  end
  utils.setCredentials(claims, found)
end

local function handle(oidcConfig, session_opts)
  local response

  if oidcConfig.bearer_jwt_auth_enable then
    response = verify_bearer_jwt(oidcConfig)
    if response then
      set_credentials(oidcConfig, response)
      utils.shareUserinfo(response)
      utils.injectGroups(response, oidcConfig.groups_claim)
      utils.injectHeaders(oidcConfig.header_names, oidcConfig.header_claims, { response })
      if not oidcConfig.disable_userinfo_header then
        utils.injectUser(response, oidcConfig.userinfo_header_name)
      end
      return
    end
  end

  if oidcConfig.introspection_endpoint then
    response = introspect(oidcConfig)
    if response then
      set_credentials(oidcConfig, response)
      utils.shareUserinfo(response)
      utils.injectGroups(response, oidcConfig.groups_claim)
      utils.injectHeaders(oidcConfig.header_names, oidcConfig.header_claims, { response })
      if not oidcConfig.disable_userinfo_header then
        utils.injectUser(response, oidcConfig.userinfo_header_name)
      end
    end
  end

  if response == nil then
    response = make_oidc(oidcConfig, session_opts)
    if response then
      -- openidc 1.8.0 rejects a missing aud and compares a string or a list
      -- with client_id, but accepts any other type unchecked; 1.9.x rejects it.
      local aud = response.id_token and response.id_token.aud
      if aud ~= nil and type(aud) ~= "string" and type(aud) ~= "table" then
        kong.log.err("ID token audience is neither a string nor a list")
        return kong.response.error(ngx.HTTP_UNAUTHORIZED)
      end
      if response.user or response.id_token then
        -- is there any scenario where lua-resty-openidc would not provide id_token?
        set_credentials(oidcConfig, response.user or response.id_token)
        utils.shareUserinfo(response.user or response.id_token)
      end
      if response.user and response.user[oidcConfig.groups_claim]  ~= nil then
        utils.injectGroups(response.user, oidcConfig.groups_claim)
      elseif response.id_token then
        utils.injectGroups(response.id_token, oidcConfig.groups_claim)
      end
      utils.injectHeaders(oidcConfig.header_names, oidcConfig.header_claims, { response.user, response.id_token })
      if (not oidcConfig.disable_userinfo_header
          and response.user) then
        utils.injectUser(response.user, oidcConfig.userinfo_header_name)
      end
      if (not oidcConfig.disable_access_token_header
          and response.access_token) then
        utils.injectAccessToken(response.access_token, oidcConfig.access_token_header_name, oidcConfig.access_token_as_bearer)
      end
      if (not oidcConfig.disable_id_token_header
          and response.id_token) then
        utils.injectIDToken(response.id_token, oidcConfig.id_token_header_name)
      end
    end
  end
end

function OidcHandler:access(config)
  local oidcConfig = utils.get_options(config)
  utils.clearIdentityHeaders(oidcConfig)

  -- partial support for plugin chaining: allow skipping requests, where higher priority
  -- plugin has already set the credentials. The 'config.anomyous' approach to define
  -- "and/or" relationship between auth plugins is not utilized
  if oidcConfig.skip_already_auth_requests and kong.client.get_credential() then
    ngx.log(ngx.DEBUG, "OidcHandler ignoring already auth request: " .. ngx.var.request_uri)
    return
  end

  if filter.shouldProcessRequest(oidcConfig) then
    local session_opts, err = session.options(config)
    if err then
      kong.log.err("Invalid plugin configuration, ", err)
      return kong.response.error(ngx.HTTP_INTERNAL_SERVER_ERROR)
    end
    handle(oidcConfig, session_opts)
  else
    ngx.log(ngx.DEBUG, "OidcHandler ignoring request, path: " .. ngx.var.request_uri)
  end

  ngx.log(ngx.DEBUG, "OidcHandler done")
end

return OidcHandler
