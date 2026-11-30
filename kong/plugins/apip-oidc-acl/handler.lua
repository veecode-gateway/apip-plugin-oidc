local ACL = {
  PRIORITY = 950,
  VERSION = "1.0.5",
}


local DENIED = { message = "You cannot consume this service" }


-- Follows a dotted path ("realm_access.roles") into the claims.
local function claim_at(claims, path)
  local value = claims
  for key in path:gmatch("[^.]+") do
    if type(value) ~= "table" then
      return nil
    end
    value = value[key]
  end
  return value
end


-- A roles claim is a list of strings or one string of names separated by
-- commas or spaces (as in the "scope" claim).
local function user_roles(claims, path)
  local value = claim_at(claims, path)
  local roles = {}
  if type(value) == "string" then
    for role in value:gmatch("[^,%s]+") do
      roles[#roles + 1] = role
    end
  elseif type(value) == "table" then
    for _, role in ipairs(value) do
      if type(role) == "string" then
        roles[#roles + 1] = role
      end
    end
  end
  return roles
end


local function has_any(list, roles)
  for _, wanted in ipairs(list) do
    for _, role in ipairs(roles) do
      if wanted == role then
        return true
      end
    end
  end
  return false
end


function ACL:access(conf)
  -- Set by apip-oidc when it authenticated this request. A request it did
  -- not authenticate (filtered, skipped, or no apip-oidc on the route) is
  -- denied, whatever headers the client sent.
  local claims = kong.ctx.shared.apip_oidc_userinfo
  if type(claims) ~= "table" then
    return kong.response.exit(403, DENIED)
  end

  local roles = user_roles(claims, conf.roles_claim)
  local allowed
  if type(conf.whitelist) == "table" then
    allowed = has_any(conf.whitelist, roles)
  elseif type(conf.blacklist) == "table" then
    allowed = not has_any(conf.blacklist, roles)
  else
    allowed = false
  end

  if not allowed then
    return kong.response.exit(403, DENIED)
  end
end


return ACL
