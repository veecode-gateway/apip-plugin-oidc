local M = {}

-- lua-resty-session options for openidc.authenticate. Without a secret,
-- lua-resty-session derives a random key in each nginx worker, so a session
-- cookie only works on the worker that issued it. With shm or redis storage
-- the cookie only carries the session id, which logout revokes.
function M.options(config)
  local opts = {}
  if type(config.session_secret) == "string" then
    local secret = ngx.decode_base64(config.session_secret)
    if not secret then
      return nil, "session secret could not be decoded"
    end
    opts.secret = secret
  end

  local storage = config.session_storage
  if storage == "shm" then
    opts.storage = "shm"
    opts.shm = { zone = config.session_shm_zone }
  elseif storage == "redis" then
    opts.storage = "redis"
    opts.redis = {
      host = config.session_redis_host,
      port = config.session_redis_port,
      username = config.session_redis_username,
      password = config.session_redis_password,
      database = config.session_redis_database,
      prefix = config.session_redis_prefix,
      ssl = config.session_redis_ssl,
      ssl_verify = config.session_redis_ssl_verify,
      server_name = config.session_redis_server_name,
    }
  end

  if next(opts) == nil then
    return nil
  end
  return opts
end

return M
