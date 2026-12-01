local cjson = require("cjson")
local constants = require "kong.constants"

local M = {}

local function parseFilters(csvFilters)
  local filters = {}
  if csvFilters ~= nil and csvFilters ~= "," then
    for pattern in string.gmatch(csvFilters, "[^,]+") do
      table.insert(filters, pattern)
    end
  end
  return filters
end

local function formatAsBearerToken(token)
  return "Bearer " .. token
end

function M.get_options(config)
  return {
    client_id = config.client_id,
    client_secret = config.client_secret,
    discovery = config.discovery,
    discovery_cache_ttl = config.discovery_cache_ttl,
    jwks_cache_ttl = config.jwks_cache_ttl,
    jwks_refresh_min_interval = config.jwks_refresh_min_interval,
    -- Keys for ID tokens in the authorization code flow, when an operator
    -- declares openidc's jwks dict.
    jwk_expires_in = config.jwks_cache_ttl,
    introspection_endpoint = config.introspection_endpoint,
    introspection_endpoint_auth_method = config.introspection_endpoint_auth_method,
    introspection_cache_ttl = config.introspection_cache_ttl,
    -- The plugin caches introspection itself (cache.lua).
    introspection_cache_ignore = true,
    timeout = config.timeout,
    bearer_only = config.bearer_only,
    realm = config.realm,
    redirect_uri = config.redirect_uri,
    scope = config.scope,
    validate_scope = config.validate_scope,
    -- openidc reads ssl_verify as a string and verifies unless it is "no".
    ssl_verify = config.ssl_verify == false and "no" or "yes",
    use_jwks = config.use_jwks,
    token_endpoint_auth_method = config.token_endpoint_auth_method,
    recovery_page_path = config.recovery_page_path,
    filters = parseFilters((config.filters or "") .. "," .. (config.ignore_auth_filters or "")),
    logout_path = config.logout_path,
    revoke_tokens_on_logout = config.revoke_tokens_on_logout,
    redirect_after_logout_uri = config.redirect_after_logout_uri,
    redirect_after_logout_with_id_token_hint = config.redirect_after_logout_with_id_token_hint,
    post_logout_redirect_uri = config.post_logout_redirect_uri,
    unauth_action = config.unauth_action,
    -- On a hit, openidc 1.8.0's jwt_verification cache skips the signature and
    -- the claim checks, and its key names neither the provider nor the audience.
    jwt_verification_cache_ignore = true,
    userinfo_header_name = config.userinfo_header_name,
    id_token_header_name = config.id_token_header_name,
    access_token_header_name = config.access_token_header_name,
    access_token_as_bearer = config.access_token_as_bearer,
    disable_userinfo_header = config.disable_userinfo_header,
    disable_id_token_header = config.disable_id_token_header,
    disable_access_token_header = config.disable_access_token_header,
    groups_claim = config.groups_claim,
    consumer_claim = config.consumer_claim,
    consumer_by = config.consumer_by,
    consumer_optional = config.consumer_optional,
    skip_already_auth_requests = config.skip_already_auth_requests,
    bearer_jwt_auth_enable = config.bearer_jwt_auth_enable,
    bearer_jwt_auth_allowed_auds = config.bearer_jwt_auth_allowed_auds,
    bearer_jwt_auth_signing_algs = config.bearer_jwt_auth_signing_algs,
    header_names = config.header_names or {},
    header_claims = config.header_claims or {},
    proxy_opts = {
      http_proxy  = config.http_proxy,
      https_proxy = config.https_proxy
    }
  }
end

-- Function set_consumer is derived from the following kong auth plugins:
-- https://github.com/Kong/kong/blob/3.0.0/kong/plugins/ldap-auth/access.lua
-- https://github.com/Kong/kong/blob/3.0.0/kong/plugins/oauth2/access.lua
-- Copyright 2016-2022 Kong Inc. Licensed under the Apache License, Version 2.0
-- https://github.com/Kong/kong/blob/3.0.0/LICENSE
local function set_consumer(consumer, credential)
  kong.client.authenticate(consumer, credential)

  local set_header = kong.service.request.set_header
  local clear_header = kong.service.request.clear_header

  if consumer and consumer.id then
    set_header(constants.HEADERS.CONSUMER_ID, consumer.id)
  else
    clear_header(constants.HEADERS.CONSUMER_ID)
  end

  if consumer and consumer.custom_id then
    set_header(constants.HEADERS.CONSUMER_CUSTOM_ID, consumer.custom_id)
  else
    clear_header(constants.HEADERS.CONSUMER_CUSTOM_ID)
  end

  if consumer and consumer.username then
    set_header(constants.HEADERS.CONSUMER_USERNAME, consumer.username)
  else
    clear_header(constants.HEADERS.CONSUMER_USERNAME)
  end

  if credential and credential.username then
    set_header(constants.HEADERS.CREDENTIAL_IDENTIFIER, credential.username)
  else
    clear_header(constants.HEADERS.CREDENTIAL_IDENTIFIER)
  end

  if credential then
    clear_header(constants.HEADERS.ANONYMOUS)
  else
    set_header(constants.HEADERS.ANONYMOUS, true)
  end
end

function M.injectAccessToken(accessToken, headerName, bearerToken)
  ngx.log(ngx.DEBUG, "Injecting " .. headerName)
  local token = accessToken
  if (bearerToken) then
    token = formatAsBearerToken(token)
  end
  kong.service.request.set_header(headerName, token)
end

function M.injectIDToken(idToken, headerName)
  ngx.log(ngx.DEBUG, "Injecting " .. headerName)
  local tokenStr = cjson.encode(idToken)
  kong.service.request.set_header(headerName, ngx.encode_base64(tokenStr))
end

-- The claims are left untouched: they may be a cached introspection answer.
function M.setCredentials(user, consumer)
  set_consumer(consumer, { id = user.sub, username = user.preferred_username })
end

-- Removes the identity headers the plugin sets, as the client sent them, so
-- the upstream only ever sees values the plugin set (RFC 9700, section 4.13).
-- Authorization is kept: it carries the client's own bearer token.
function M.clearIdentityHeaders(config)
  local names = { config.userinfo_header_name, config.id_token_header_name, config.access_token_header_name }
  for _, name in ipairs(config.header_names or {}) do
    names[#names + 1] = name
  end
  for _, name in ipairs(names) do
    if type(name) == "string" and name:lower() ~= "authorization" then
      kong.service.request.clear_header(name)
    end
  end
end

-- apip-oidc-acl reads the claims from here, never from a request header.
function M.shareUserinfo(user)
  kong.ctx.shared.apip_oidc_userinfo = user
end

function M.injectUser(user, headerName)
  ngx.log(ngx.DEBUG, "Injecting " .. headerName)
  local userinfo = cjson.encode(user)
  kong.service.request.set_header(headerName, ngx.encode_base64(userinfo))
end

function M.injectGroups(user, claim)
  if user[claim] ~= nil then
    kong.ctx.shared.authenticated_groups = user[claim]
  end
end

function M.injectHeaders(header_names, header_claims, sources)
  if #header_names ~= #header_claims then
    kong.log.err('Different number of elements provided in header_names and header_claims. Headers will not be added.')
    return
  end
  for i = 1, #header_names do
    local header, claim
    header = header_names[i]
    claim = header_claims[i] 
    kong.service.request.clear_header(header)
    for j = 1, #sources do
      local source, claim_value
      source = sources[j]
      claim_value = source[claim]
      -- Convert table to string if claim is a table
      if type(claim_value) == "table" then
        claim_value = table.concat(claim_value, ", ")
      end
      if (source and source[claim]) then
        kong.service.request.set_header(header, claim_value)
        break
      end
    end
  end
end

-- The bearer token in the Authorization header, or nil, read as openidc
-- reads it: everything after the first space.
function M.bearer_token()
  local header = ngx.req.get_headers()['Authorization']
  if type(header) ~= "string" then
    return nil
  end
  local divider = header:find(" ", 1, true)
  if divider and header:sub(1, divider - 1):lower() == "bearer" then
    return header:sub(divider + 1)
  end
end

function M.has_bearer_access_token()
  local header = ngx.req.get_headers()['Authorization']
  if header and header:find(" ") then
    local divider = header:find(' ')
    if string.lower(header:sub(0, divider-1)) == string.lower("Bearer") then
      return true
    end
  end
  return false
end

-- verify if tables t1 and t2 have at least one common string item
-- instead of table, also string can be provided as t1 or t2
function M.has_common_item(t1, t2)
  if t1 == nil or t2 == nil then
    return false
  end
  if type(t1) == "string" then
    t1 = { t1 }
  end
  if type(t2) == "string" then
    t2 = { t2 }
  end
  for _, i1 in pairs(t1) do
    for _, i2 in pairs(t2) do
      if type(i1) == "string" and type(i2) == "string" and i1 == i2 then
        return true
      end
    end
  end
  return false
end

return M
