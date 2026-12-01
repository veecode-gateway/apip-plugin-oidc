# Changelog

All changes to the VeeCode APIP fork of [revomatico/kong-oidc](https://github.com/revomatico/kong-oidc), itself a fork of [nokia/kong-oidc](https://github.com/nokia/kong-oidc). Both upstreams are archived. This fork starts from revomatico's `v1.4.0-1` (commit `1b67d1a`); the handler `VERSION` stays upstream's `1.3.0`.

## 1.4.0.7

Documentation only; the code is unchanged since `1.4.0.6`.

- The README is rewritten as the plugins' reference ([PDR-0008](https://github.com/veecode-gateway/apip-plugins/blob/main/docs/pdr/0008-plugin-documentation.md)), and a spec fails when a configuration field is missing from it.
- Corrected: `X-Credential-Identifier` carries the `preferred_username` claim, not `sub`.

## 1.4.0.6

**Breaking:** the configuration changes; no APIP release shipped an earlier version. Update a `1.4.0.5` configuration as follows. In DB mode, Kong does not revalidate stored plugin configurations, and a stored string `"no"` reads as true: delete and recreate every `apip-oidc` plugin rather than upgrading in place.

### Changed

- These fields are booleans instead of the strings `"yes"` and `"no"`: `bearer_only`, `validate_scope`, `ssl_verify`, `use_jwks`, `redirect_after_logout_with_id_token_hint`, `access_token_as_bearer`, `disable_userinfo_header`, `disable_id_token_header`, `disable_access_token_header`, `revoke_tokens_on_logout`, `skip_already_auth_requests`, `bearer_jwt_auth_enable`.
- `unauth_action` accepts only `auth` or `deny`; anything else used to mean `deny`.
- `token_endpoint_auth_method` and `introspection_endpoint_auth_method` accept only `client_secret_basic`, `client_secret_post` or `client_secret_jwt`, the methods `lua-resty-openidc` can use with the plugin's settings.
- `discovery` has no default; it was `https://.well-known/openid-configuration`, which never worked.
- `redirect_uri` is required when the plugin can start a login (`unauth_action = auth` and `bearer_only = false`), and must be a path or an `http(s)` URL. Without it, the plugin used to take the request path with its trailing slash toggled, so each protected path had its own callback to register with the provider.
- `client_secret` and `session_secret` accept vault references (`{vault://env/...}`).
- The `X-Userinfo` header and `kong.ctx.shared.apip_oidc_userinfo` carry the provider's claims as they are; the plugin used to add `id` and `username` fields to them. The credential still has `id` (from `sub`) and `username` (from `preferred_username`).

### Removed

- `response_type`: `lua-resty-openidc` 1.8.0 always uses `code` and ignored it.
- `introspection_cache_ignore`: a string that `lua-resty-openidc` read as true whatever its value, so introspection was never cached. Replaced by `introspection_cache_ttl`.

### Added

- The plugin caches provider data in `kong.cache` (per worker, then per node), with no nginx configuration. Before, it fetched the discovery document and, for bearer JWTs, the provider's keys on every request, because Kong declares none of `lua-resty-openidc`'s shared dicts. Measured with 4 workers and 20 requests: 1 discovery and 1 JWKS fetch instead of 20 each.
  - `discovery_cache_ttl` (default 3600 s).
  - `jwks_cache_ttl` (default 3600 s): signing keys, by key id. A key the provider removes keeps validating tokens until it expires.
  - `jwks_refresh_min_interval` (default 30 s): a token signed with a key id missing from the cached keys refetches them at most once per interval per node, whether or not the fetch succeeds. A new key works on its first token unless the keys were fetched less than an interval ago, and tokens with made-up key ids no longer make every request call the provider (before: one or two JWKS fetches per such request).
  - While the provider cannot be reached, Kong keeps serving an expired discovery document or key set, 30 s at a time (`db_resurrect_ttl`), so logins and bearer tokens keep working through an outage; a key the provider removed during the outage also keeps working until it is reachable again.
  - Entries fetched with `ssl_verify = false` are kept apart and never serve a route that verifies.
  - `introspection_cache_ttl` (default 0, off): caches active introspection answers, never past the token's `exp`. Inactive answers and errors are never cached. A cached answer keeps a revoked token working for that long, so turn it on knowingly; 60 s is a reasonable value.
  - `0` turns each cache off. In DB-less mode, loading a new configuration empties them.
- `session_storage` (`cookie`, the default, `shm` or `redis`) with `session_shm_zone` and `session_redis_*`: keep login sessions on the server, so the cookie carries only a session id. Logout then revokes the session, and providers whose tokens make the cookie too large work. `shm` needs a `lua_shared_dict` and serves one node; `redis` serves them all.
- Specs for logout and access token renewal with the refresh token, and for `shm` and `redis` session storage on 4 workers (Redis is now a Pongo dependency).
- `consumer_claim`, `consumer_by` and `consumer_optional` map the authenticated user to a Kong consumer, so per-consumer plugins such as `rate-limiting` apply to OIDC users. A token whose claim matches no consumer gets 403 unless `consumer_optional` is set.

## 1.4.0.5

### Security

Mitigations for security fixes in `lua-resty-openidc` 1.9.x that 1.8.0 lacks; the plugin cannot move to 1.9.x until Kong's own library pins move.

- `apip-oidc` never uses openidc's `jwt_verification` cache. On 1.8.0 a hit in that cache skips the signature and the plugin's audience and issuer checks, and its key names neither, so with a `lua_shared_dict jwt_verification` declared, a token accepted on one route passed every other `apip-oidc` route, including routes for another audience or another provider. Kong declares no such dict, so only operators who added it were exposed.
- `apip-oidc` rejects an introspection answer whose `active` claim is not the boolean `true`. openidc 1.8.0 accepted any truthy value, such as the string `"false"`.
- `apip-oidc` rejects an ID token whose `aud` is neither a string nor a list, with a 401. openidc 1.8.0 accepted other types without comparing them with `client_id`.

The other 1.9.x fixes do not apply: 1.8.0 has no DPoP support, and the logout and revocation-store fixes concern server-side session storage, which the plugin does not configure.

## 1.4.0.4

### Security

- `apip-oidc` removes the identity headers it sets (`userinfo_header_name`, `id_token_header_name`, `access_token_header_name` and every `header_names` entry) from the incoming request before anything else, as [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700) section 4.13 asks of a reverse proxy. Before, it only ever set them, so on a path in `filters`, with `skip_already_auth_requests`, or with a `disable_*_header` option, the upstream received the values the client sent, for example a forged `X-Userinfo`. `Authorization` is kept, since it carries the client's own bearer token.

### Changed

- `apip-oidc`: `session_secret` defaults to a random 32-byte secret, generated when the plugin is configured and stored with its configuration, as in Kong's `session` plugin. Before, without it, each nginx worker used its own random key, so the session cookie failed on the other workers and the user was sent back to the provider. In DB-less mode each node generates its own when it loads its declarative configuration: set `session_secret` explicitly when several nodes serve the same logins.

## 1.4.0.3

### Fixed

- `apip-oidc`: `session_secret` works. The plugin wrote it to `ngx.var.session_secret`, which Kong does not define, so every request on a route with `session_secret` failed with a 500 (`variable "session_secret" not found for writing`). It is now passed to `lua-resty-session` as the session secret. Without it, each nginx worker derives its own random key and a session only works on the worker that created it, so set it for the authorization code flow.
- `apip-oidc`: a `session_secret` that is not base64 is rejected when the plugin is configured, instead of failing each request.

### Added

- Specs against a fake OpenID provider ([mock-oauth2-server](https://github.com/navikt/mock-oauth2-server), a Pongo dependency): the authorization code flow, the session cookie on every one of 4 workers, bearer JWTs (signed and tampered), introspection (active and unknown tokens), and `apip-oidc-acl` on a provider's token.

## 1.4.0.2

Adds `apip-oidc-acl`, from [pravin-raha/kong-plugin-oidc-acl](https://github.com/pravin-raha/kong-plugin-oidc-acl) `v1.0-5` (handler `VERSION` `1.0.5`, upstream's `1.0-5` in the form Kong accepts). For `apip-oidc-acl`, lists every change on top of upstream.

### Security

- `apip-oidc-acl` decides on the claims `apip-oidc` authenticated, never on a request header. Upstream read the roles from the `X-Userinfo` header, so on a request `oidc` did not authenticate (a path in `filters`, `skip_already_auth_requests`, or no `oidc` on the route) a client could send its own header with any role and pass. Such requests are now denied.

### Added

- `apip-oidc-acl`: allows or denies requests by the user's roles. Enable it with `KONG_PLUGINS=bundled,apip-oidc,apip-oidc-acl`; it only works on a route or service that also has `apip-oidc`.
- `apip-oidc-acl`: `roles_claim` sets where the roles are, as a dotted path into the claims (default `realm_access.roles`, Keycloak's realm roles). The claim may be a list or a string of names separated by commas or spaces.
- `apip-oidc`: keeps the claims it authenticated (the userinfo, else the ID token, the introspection result or the verified JWT) in `kong.ctx.shared.apip_oidc_userinfo`, whether or not `disable_userinfo_header` is set.
- Specs for `apip-oidc-acl`, and specs that run both plugins in Kong against a stub introspection endpoint, including spoofed `X-Userinfo` headers.

### Changed

- `apip-oidc-acl`: `blacklist` works. Upstream accepted it but only read `whitelist`, so a blacklist-only configuration failed with a 500.
- `apip-oidc-acl`: claims without the roles claim, or with a value that is not a list or a string, are denied instead of failing with a 500.
- `apip-oidc-acl`: `userinfo_header_name` is removed; it has no use now that roles do not come from a header.
- `apip-oidc-acl`: its functions are local; upstream defined three globals.

## 1.4.0.1

First release as `apip-plugin-oidc`.

### Security

- `ssl_verify` now defaults to `yes`: the plugin checks the TLS certificate of the OpenID provider (discovery, token, userinfo, introspection and JWKS calls). Upstream defaulted to `no`. Set `ssl_verify = "no"` only for a provider you reach over a trusted network.

### Changed

- Kong plugin name is `apip-oidc` (was `oidc`, with schema name `kong-oidc`). Enable it with `KONG_PLUGINS=bundled,apip-oidc`.
- Rock renamed from `kong-plugin-oidc` to `apip-plugin-oidc`. It pins `lua-resty-openidc == 1.8.0-1` (was `~> 1.7.6-3`, which needs a `lua-resty-session` older than the one Kong 3.10 ships) and `lua-resty-jwt == 0.2.3-0`, the version Kong already ships.
- The handler's helper functions (`handle`, `make_oidc`, `introspect`, `verify_bearer_jwt`) are local; they were globals.

### Known issues

- `session_secret` does not work: the plugin writes it to `ngx.var.session_secret`, which Kong's nginx configuration does not define and `lua-resty-session` 4 does not read. Leave it unset. Inherited from upstream; fixed in 1.4.0.3.

### Removed

- Upstream's Travis CI, Docker-based test environment and `luaunit` unit tests. The unit tests are ported to busted specs in `spec/apip-oidc/` and run with Pongo against `veecode/kong`.
