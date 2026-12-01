-- Maps the authenticated claims to a Kong consumer, so per-consumer plugins
-- (rate limiting, ACLs by consumer group) apply to OIDC users.
local M = {}

-- Lookups by username or custom_id are cached for this long. Kong invalidates
-- a consumer's cache entry by id only, so a consumer renamed in the meantime
-- may still match its old value until then; a deleted one stops matching at
-- once, since the consumer itself is loaded by id.
local LOOKUP_TTL = 60

local function find_id(by, value)
  local consumer, err
  if by == "id" then
    consumer, err = kong.db.consumers:select({ id = value })
  elseif by == "username" then
    consumer, err = kong.db.consumers:select_by_username(value)
  else
    consumer, err = kong.db.consumers:select_by_custom_id(value)
  end
  if err then
    return nil, err
  end
  -- false, not nil: kong.cache caches nil with neg_ttl, and 0 means forever.
  return consumer and consumer.id or false
end

local function load(id)
  return kong.db.consumers:select({ id = id })
end

-- The consumer whose consumer_by field equals the consumer_claim claim, or
-- nil when consumer_claim is not set or nothing matches.
function M.find(conf, claims)
  if not conf.consumer_claim then
    return nil
  end
  local value = claims[conf.consumer_claim]
  if type(value) ~= "string" or value == "" then
    return nil
  end

  for _, by in ipairs(conf.consumer_by) do
    if by ~= "id" or require("kong.tools.uuid").is_valid_uuid(value) then
      local id, err = kong.cache:get("apip-oidc:consumer:" .. by .. ":" .. value, { ttl = LOOKUP_TTL },
                                     find_id, by, value)
      if err then
        return nil, err
      end
      if id then
        local consumer
        consumer, err = kong.cache:get(kong.db.consumers:cache_key(id), nil, load, id)
        if err then
          return nil, err
        end
        if consumer then
          return consumer
        end
      end
    end
  end
  return nil
end

return M
