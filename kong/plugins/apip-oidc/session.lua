local M = {}

-- lua-resty-session options for openidc.authenticate. Without a secret,
-- lua-resty-session derives a random key in each nginx worker, so a session
-- cookie only works on the worker that issued it.
function M.options(config)
  if type(config.session_secret) ~= "string" then
    return nil
  end
  local secret = ngx.decode_base64(config.session_secret)
  if not secret then
    return nil, "session secret could not be decoded"
  end
  return { secret = secret }
end

return M
