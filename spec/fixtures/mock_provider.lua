-- Client for the mockoauth2 Pongo dependency (.pongo/mockoauth2.yml).
local http = require "resty.http"
local cjson = require "cjson"

local M = {}

M.BASE = "http://mockoauth2:8080/default"
M.DISCOVERY = M.BASE .. "/.well-known/openid-configuration"
M.INTROSPECTION = M.BASE .. "/introspect"
M.CLIENT_ID = "kong"
M.CLIENT_SECRET = "secret"


-- An access token (a signed JWT) from the client credentials grant.
function M.access_token()
  local res = assert(http.new():request_uri(M.BASE .. "/token", {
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
