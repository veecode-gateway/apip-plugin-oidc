-- Provider data cached in kong.cache: an LRU per worker in front of a shared
-- dict per node, purged when a DB-less node loads a new configuration. A TTL
-- of 0 turns a cache off. See docs/research/oidc-caching.md in apip-plugins.
--
-- While the provider cannot be reached, kong.cache keeps serving an expired
-- discovery document or key set, 30 s (db_resurrect_ttl) at a time.
local cjson = require "cjson.safe"
local http = require "resty.http"
local sha256_hex = require("kong.tools.sha256").sha256_hex

local M = {}

local PREFIX = "apip-oidc:"
-- lua-resty-http waits 60 s by default.
local DEFAULT_TIMEOUT = 10000

-- Entries fetched without TLS verification never serve routes that verify.
local function prefix(conf)
  return PREFIX .. (conf.ssl_verify == "no" and "insecure:" or "")
end


local function openidc()
  return require("resty.openidc")
end

local function cached(key, ttl, cb, ...)
  if ttl <= 0 then
    return cb(...)
  end
  local value, err = kong.cache:get(key, { ttl = ttl }, cb, ...)
  if err then
    return nil, err
  end
  return value
end


local function fetch_discovery(conf)
  return openidc().get_discovery_doc({
    discovery = conf.discovery,
    discovery_expires_in = conf.discovery_cache_ttl,
    timeout = conf.timeout,
    ssl_verify = conf.ssl_verify,
    proxy_opts = conf.proxy_opts,
  })
end

-- The provider's discovery document, as a table openidc accepts in place of
-- the discovery URL.
function M.discovery(conf)
  if type(conf.discovery) == "table" then
    return conf.discovery
  end
  return cached(prefix(conf) .. "discovery:" .. conf.discovery, conf.discovery_cache_ttl, fetch_discovery, conf)
end


-- The discovery document if this node has it cached, without fetching it.
function M.cached_discovery(conf)
  if type(conf.discovery) == "table" then
    return conf.discovery
  end
  if conf.discovery_cache_ttl <= 0 then
    return nil
  end
  local _, _, doc = kong.cache:probe(prefix(conf) .. "discovery:" .. conf.discovery)
  return doc
end


local function pem_from_jwk(jwk)
  if type(jwk.x5c) == "table" and type(jwk.x5c[1]) == "string" then
    local cert, err = require("resty.openssl.x509").new(ngx.decode_base64(jwk.x5c[1]) or "", "DER")
    if not cert then
      return nil, err
    end
    local key
    key, err = cert:get_pubkey()
    if not key then
      return nil, err
    end
    return key:tostring("public", "PEM")
  end
  local key, err = require("resty.openssl.pkey").new(cjson.encode(jwk), { format = "JWK" })
  if not key then
    return nil, err
  end
  return key:tostring("public", "PEM")
end

local function fetch_jwks(conf, uri)
  local httpc = http.new()
  httpc:set_timeout(conf.timeout or DEFAULT_TIMEOUT)
  if conf.proxy_opts and (conf.proxy_opts.http_proxy or conf.proxy_opts.https_proxy) then
    httpc:set_proxy_options(conf.proxy_opts)
  end
  local res, err = httpc:request_uri(uri, { ssl_verify = conf.ssl_verify ~= "no" })
  if not res then
    return nil, "JWKS request failed: " .. tostring(err)
  end
  if res.status ~= 200 then
    return nil, "JWKS request answered " .. res.status
  end
  local doc = cjson.decode(res.body)
  if type(doc) ~= "table" or type(doc.keys) ~= "table" then
    return nil, "JWKS is not a JSON key set"
  end

  local keys, count = {}, 0
  for _, jwk in ipairs(doc.keys) do
    if type(jwk) == "table" and (jwk.use == nil or jwk.use == "sig") then
      local pem, perr = pem_from_jwk(jwk)
      if pem then
        keys[type(jwk.kid) == "string" and jwk.kid or ("#" .. count)] = pem
        count = count + 1
      else
        kong.log.warn("skipping a JWKS key that cannot be read: ", perr)
      end
    end
  end
  return { fetched_at = ngx.now(), keys = keys, count = count }
end

local function lookup(entry, kid)
  if not entry then
    return nil
  end
  if kid then
    return entry.keys[kid]
  end
  -- A token without kid is accepted only when the set has a single key.
  if entry.count == 1 then
    local _, pem = next(entry.keys)
    return pem
  end
end

local NO_KEY = "no key in the JWKS matches the token"

local function found(entry, kid)
  local pem = lookup(entry, kid)
  if pem then
    return pem
  end
  return nil, NO_KEY
end

-- The PEM of the key that signed `token`, from the JWKS at `uri`. A key id
-- missing from the cached set refetches it, at most once per
-- jwks_refresh_min_interval per node: a rotated-in key works on its first
-- token unless the keys were fetched less than that long ago, and unknown key
-- ids cannot make every request call the provider, even while it fails.
function M.public_key(conf, uri, token)
  local jwt = require("resty.jwt"):load_jwt(token)
  if not jwt or not jwt.valid or type(jwt.header) ~= "table" then
    return nil, "invalid jwt"
  end
  local kid = jwt.header.kid
  if kid ~= nil and type(kid) ~= "string" then
    return nil, "invalid key id"
  end

  if conf.jwks_cache_ttl <= 0 then
    local entry, err = fetch_jwks(conf, uri)
    if not entry then
      return nil, err
    end
    return found(entry, kid)
  end

  local key = prefix(conf) .. "jwks:" .. uri
  local opts = { ttl = conf.jwks_cache_ttl }
  local entry, err = kong.cache:get(key, opts, fetch_jwks, conf, uri)
  if not entry then
    return nil, err
  end
  local pem = lookup(entry, kid)
  if pem then
    return pem
  end

  -- Another worker may have refreshed the node's copy already.
  local _, _, shared = kong.cache:probe(key)
  if type(shared) == "table" and shared.fetched_at > entry.fetched_at then
    entry = shared
    pem = lookup(entry, kid)
    if pem then
      return pem
    end
  end

  if ngx.now() - entry.fetched_at < conf.jwks_refresh_min_interval then
    return nil, NO_KEY
  end
  -- One attempt per interval and node, whether or not the fetch succeeds.
  local first = false
  kong.cache:get(key .. ":refresh", { ttl = conf.jwks_refresh_min_interval }, function()
    first = true
    return true
  end)
  if not first then
    return nil, NO_KEY
  end
  entry, err = kong.cache:renew(key, opts, fetch_jwks, conf, uri)
  if not entry then
    return nil, err
  end
  return found(entry, kid)
end


-- openidc.introspect, with active answers cached for introspection_cache_ttl
-- and never past the token's exp. Inactive answers and errors are never
-- cached, and a cached answer is never served once expired, so a token
-- revoked at the provider is refused at most introspection_cache_ttl later.
function M.introspect(conf, token)
  local ttl = conf.introspection_cache_ttl
  if ttl <= 0 or not token then
    return openidc().introspect(conf)
  end

  local key = PREFIX .. "introspection:" .. sha256_hex(conf.introspection_endpoint .. "\n"
    .. conf.client_id .. "\n" .. token)
  local remaining, _, value = kong.cache:probe(key)
  if value ~= nil and remaining and remaining > 0 then
    return value
  end

  local res, err = openidc().introspect(conf)
  if err or type(res) ~= "table" or res.active ~= true then
    return res, err
  end
  if type(res.exp) == "number" then
    ttl = math.min(ttl, res.exp - ngx.time())
  end
  if ttl >= 1 then
    kong.cache:get(key, { ttl = ttl }, function() return res end)
  end
  return res
end

return M
