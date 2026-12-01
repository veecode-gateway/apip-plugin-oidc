local typedefs = require "kong.db.schema.typedefs"
local get_rand_bytes = require("kong.tools.rand").get_rand_bytes


-- As Kong's session plugin: evaluated when the schema loads, and stored with
-- the plugin's configuration when Kong fills in the default, so every worker
-- and node that reads that configuration uses the same secret.
local function random_session_secret()
  return ngx.encode_base64(get_rand_bytes(32, true))
end

-- lua-resty-openidc 1.8.0's client authentication methods, less
-- private_key_jwt, which needs a private key the plugin does not take.
local AUTH_METHODS = { "client_secret_basic", "client_secret_post", "client_secret_jwt" }

local function flag(default)
  return { type = "boolean", required = true, default = default }
end

local function ttl(default)
  return { type = "integer", required = true, default = default, between = { 0, 86400 } }
end

local function redirect_uri(value)
  if value:sub(1, 1) == "/" or value:match("^https?://[^/]") then
    return true
  end
  return nil, "must be a path starting with / or an http(s) URL"
end

local function base64(value)
  if ngx.decode_base64(value) then
    return true
  end
  return nil, "must be base64-encoded"
end


return {
  name = "apip-oidc",
  fields = {
    { consumer = typedefs.no_consumer },
    { protocols = typedefs.protocols_http },
    {
      config = {
        type = "record",
        fields = {
          { client_id = { type = "string", required = true } },
          { client_secret = { type = "string", required = true, referenceable = true } },
          { discovery = { type = "string", required = true } },
          { introspection_endpoint = { type = "string" } },
          { introspection_endpoint_auth_method = { type = "string", one_of = AUTH_METHODS } },
          { introspection_cache_ttl = ttl(0) },
          { discovery_cache_ttl = ttl(3600) },
          { jwks_cache_ttl = ttl(3600) },
          { jwks_refresh_min_interval = ttl(30) },
          { timeout = { type = "number" } },
          { bearer_only = flag(false) },
          { realm = { type = "string", required = true, default = "kong" } },
          { redirect_uri = { type = "string", custom_validator = redirect_uri } },
          { scope = { type = "string", required = true, default = "openid" } },
          { validate_scope = flag(false) },
          { ssl_verify = flag(true) },
          { use_jwks = flag(false) },
          { token_endpoint_auth_method = { type = "string", required = true, default = "client_secret_post",
                                           one_of = AUTH_METHODS } },
          { session_secret = { type = "string", required = false, default = random_session_secret(),
                               referenceable = true, custom_validator = base64 } },
          { session_storage = { type = "string", required = true, default = "cookie",
                                one_of = { "cookie", "shm", "redis" } } },
          { session_shm_zone = { type = "string", required = true, default = "sessions" } },
          { session_redis_host = { type = "string", required = true, default = "127.0.0.1" } },
          { session_redis_port = typedefs.port { required = true, default = 6379 } },
          { session_redis_username = { type = "string", referenceable = true } },
          { session_redis_password = { type = "string", referenceable = true } },
          { session_redis_database = { type = "integer", required = true, default = 0, between = { 0, 2147483647 } } },
          { session_redis_prefix = { type = "string" } },
          { session_redis_ssl = flag(false) },
          { session_redis_ssl_verify = flag(true) },
          { session_redis_server_name = typedefs.sni },
          { recovery_page_path = { type = "string" } },
          { logout_path = { type = "string", default = "/logout" } },
          { redirect_after_logout_uri = { type = "string", default = "/" } },
          { redirect_after_logout_with_id_token_hint = flag(false) },
          { post_logout_redirect_uri = { type = "string" } },
          { unauth_action = { type = "string", required = true, default = "auth", one_of = { "auth", "deny" } } },
          { filters = { type = "string" } },
          { ignore_auth_filters = { type = "string" } },
          { userinfo_header_name = { type = "string", default = "X-USERINFO" } },
          { id_token_header_name = { type = "string", default = "X-ID-Token" } },
          { access_token_header_name = { type = "string", default = "X-Access-Token" } },
          { access_token_as_bearer = flag(false) },
          { disable_userinfo_header = flag(false) },
          { disable_id_token_header = flag(false) },
          { disable_access_token_header = flag(false) },
          { revoke_tokens_on_logout = flag(false) },
          { groups_claim = { type = "string", default = "groups" } },
          { consumer_claim = { type = "string" } },
          { consumer_by = { type = "array", required = true, default = { "username", "custom_id" }, len_min = 1,
                            elements = { type = "string", one_of = { "id", "username", "custom_id" } } } },
          { consumer_optional = flag(false) },
          { skip_already_auth_requests = flag(false) },
          { bearer_jwt_auth_enable = flag(false) },
          { bearer_jwt_auth_allowed_auds = { type = "array", elements = { type = "string" } } },
          { bearer_jwt_auth_signing_algs = { type = "array", required = true, elements = { type = "string" },
                                             default = { "RS256" } } },
          { header_names = { type = "array", required = true, elements = { type = "string" }, default = {} } },
          { header_claims = { type = "array", required = true, elements = { type = "string" }, default = {} } },
          { http_proxy = { type = "string" } },
          { https_proxy = { type = "string" } },
        },
      },
    },
  },
  entity_checks = {
    -- The plugin starts a login only when unauth_action is auth and the route
    -- is not bearer_only; openidc then needs the callback.
    { custom_entity_check = {
        field_sources = { "config.unauth_action", "config.bearer_only", "config.redirect_uri" },
        run_with_missing_fields = true,
        fn = function(entity)
          local conf = entity.config
          local uri = conf.redirect_uri
          if conf.unauth_action == "auth" and not conf.bearer_only and (uri == nil or uri == ngx.null) then
            return nil, "redirect_uri is required when unauth_action is auth and bearer_only is false"
          end
          return true
        end,
    } },
  },
}
