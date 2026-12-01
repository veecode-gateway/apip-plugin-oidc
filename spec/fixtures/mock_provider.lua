-- Client for the mockoauth2 Pongo dependency (.pongo/mockoauth2.yml).
local http = require "resty.http"
local cjson = require "cjson"

local M = {}

M.BASE = "http://mockoauth2:8080/default"
M.DISCOVERY = M.BASE .. "/.well-known/openid-configuration"
M.INTROSPECTION = M.BASE .. "/introspect"
M.CLIENT_ID = "kong"
M.CLIENT_SECRET = "secret"


-- An access token (a signed JWT) from the client credentials grant. `base`
-- defaults to M.BASE; the token's issuer is the base it was asked from.
function M.access_token(base)
  local res = assert(http.new():request_uri((base or M.BASE) .. "/token", {
    method = "POST",
    body = "grant_type=client_credentials&scope=openid&client_id=" .. M.CLIENT_ID
           .. "&client_secret=" .. M.CLIENT_SECRET,
    headers = { ["Content-Type"] = "application/x-www-form-urlencoded" },
  }))
  assert(res.status == 200, "token request failed: " .. res.status .. " " .. res.body)
  return cjson.decode(res.body).access_token
end


-- Follows the provider's authorize redirect; returns where it sends the browser.
function M.authorize(url)
  local res = assert(http.new():request_uri(url, { method = "GET" }))
  assert(res.status == 302, "authorize answered " .. res.status .. " " .. res.body)
  return res.headers["Location"]
end


-- Logs in through the authorization code flow on a Kong route; returns the
-- session cookie. `base` is the provider base the route's discovery uses.
function M.log_in(client, host, base)
  -- Each body is read so the next request can reuse the connection.
  local res = client:get("/anything", { headers = { host = host } })
  res:read_body()
  assert(res.status == 302, "expected a redirect to the provider, got " .. res.status)
  local authorize = res.headers["Location"]
  assert(authorize:find((base or M.BASE) .. "/authorize?", 1, true), authorize)
  local state_cookie = M.cookies(res)

  local callback = M.authorize(authorize)
  local path = assert(callback:match("^https?://[^/]+(/.*)$"), callback)

  res = client:get(path, { headers = { host = host, cookie = state_cookie } })
  res:read_body()
  assert(res.status == 302, "callback answered " .. res.status)
  assert(res.headers["Location"] == "/anything", res.headers["Location"])
  return M.cookies(res)
end


-- "name=value" of every Set-Cookie in a response, joined for a Cookie header.
function M.cookies(res)
  local set = res.headers["Set-Cookie"]
  if type(set) == "string" then
    set = { set }
  end
  local pairs_ = {}
  for _, cookie in ipairs(set or {}) do
    pairs_[#pairs_ + 1] = cookie:match("^[^;]+")
  end
  return table.concat(pairs_, "; ")
end

return M
