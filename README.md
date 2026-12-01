# apip-plugin-oidc

Two Kong Gateway plugins for OpenID Connect, in one rock:

- `apip-oidc` makes Kong an OpenID Connect relying party: it logs users in through the authorization code flow and keeps a session, and it validates bearer tokens as JWTs or by introspection. It is built on [`lua-resty-openidc`](https://github.com/zmartzone/lua-resty-openidc).
- `apip-oidc-acl` allows or denies requests by the user's roles in the claims `apip-oidc` authenticated. It only works on a route or service that also has `apip-oidc`.

This README is the reference for the version it is tagged with ([PDR-0008](https://github.com/veecode-gateway/apip-plugins/blob/main/docs/pdr/0008-plugin-documentation.md)). Both plugins started as forks, `apip-oidc` of [revomatico/kong-oidc](https://github.com/revomatico/kong-oidc) `v1.4.0-1` (itself a fork of [nokia/kong-oidc](https://github.com/nokia/kong-oidc); both archived) and `apip-oidc-acl` of [pravin-raha/kong-plugin-oidc-acl](https://github.com/pravin-raha/kong-plugin-oidc-acl) `v1.0-5`. Their configuration and behavior have changed enough that upstream's documentation no longer applies; [CHANGELOG.md](CHANGELOG.md) lists every change.

## Installation

The rock ships in VeeCode APIP images through the [`apip-plugins`](https://github.com/veecode-gateway/apip-plugins) bundle. On another Kong 3.x:

```bash
luarocks install apip-plugin-oidc
```

Plugins are opt-in; enable them by name:

```bash
export KONG_PLUGINS=bundled,apip-oidc,apip-oidc-acl
```

The rock pins its libraries to exact versions: [`lua-resty-openidc`](https://github.com/zmartzone/lua-resty-openidc) `1.8.0-1`, the newest release that works with the `lua-resty-session` and `lua-resty-openssl` versions Kong 3.10 ships, and [`lua-resty-jwt`](https://github.com/cdbattags/lua-resty-jwt) `0.2.3-0`, the version Kong already ships.

## apip-oidc

### How a request is authenticated

`apip-oidc` (priority 1000) first removes from the request every header it sets itself (`userinfo_header_name`, `id_token_header_name`, `access_token_header_name` and each `header_names` entry, but never `Authorization`), so the upstream only ever sees values the plugin set ([RFC 9700](https://www.rfc-editor.org/rfc/rfc9700) section 4.13). Requests whose path matches `filters` or `ignore_auth_filters`, and, with `skip_already_auth_requests`, requests a higher-priority auth plugin already authenticated, then pass without authentication.

Every other request goes through these steps, in order:

1. **Bearer JWT**, with `bearer_jwt_auth_enable`. A JWT in `Authorization: Bearer` is verified against the provider's signing keys, and its `iss` (the provider's issuer), `sub`, `aud` (one of `bearer_jwt_auth_allowed_auds`, else `client_id`), `exp`, `iat` and `nbf` are checked, with 120 s of clock leeway. A valid token authenticates the request; an invalid one falls through to the next step.
2. **Introspection**, with `introspection_endpoint`, when the request has a bearer token or `bearer_only` is set. The token is sent to the endpoint, and only an answer with `active: true` (a JSON boolean) is accepted. With `use_jwks`, the token is verified as a JWT against the provider's keys instead, without the claim checks of step 1. With `validate_scope`, the token's `scope` must contain `scope`, or the request gets 403. When this step fails, a `bearer_only` route answers 401 with a `WWW-Authenticate` header; other routes fall through.
3. **Authorization code flow.** A request with a valid session passes. Without one, `unauth_action = auth` redirects the browser to the provider, and `deny` answers 401. The provider sends the browser back to `redirect_uri`, where the plugin exchanges the code for tokens, verifies the ID token, fetches the userinfo, starts the session and redirects to the page first requested. An access token that expires is renewed with the refresh token, when the provider issued one. `logout_path` ends the session and redirects to `redirect_after_logout_uri` (default `/`); clear that field to redirect to the provider's `end_session_endpoint` instead.

`redirect_uri` is a path (`/callback`, on the request's host) or a full URL. It must reach a route where `apip-oidc` runs, and be registered with the provider. The schema requires it whenever the plugin can start a login, that is when `unauth_action` is `auth` and `bearer_only` is false.

### What the upstream receives

On an authenticated request, the plugin sets:

| Header | Content |
| --- | --- |
| `userinfo_header_name` (`X-USERINFO`) | The claims, as base64 JSON: the userinfo in the code flow, the verified JWT, or the introspection answer. Off with `disable_userinfo_header` |
| `id_token_header_name` (`X-ID-Token`) | The ID token's claims, as base64 JSON; code flow only. Off with `disable_id_token_header` |
| `access_token_header_name` (`X-Access-Token`) | The access token; code flow only. With `access_token_as_bearer` it is sent as `Bearer <token>`, so `access_token_header_name = Authorization` passes it as a normal bearer token. Off with `disable_access_token_header` |
| each of `header_names` | The claim at the same position in `header_claims`; a list claim is joined with commas |
| `X-Credential-Identifier`, `X-Consumer-*` | Kong's own headers: `X-Credential-Identifier` carries the `preferred_username` claim, and `X-Consumer-*` the consumer mapped with `consumer_claim` |

For other plugins on the same route, it sets:

- the credential, `{ id = <sub>, username = <preferred_username> }`, through `kong.client.authenticate`, and with `consumer_claim` the consumer;
- `kong.ctx.shared.apip_oidc_userinfo`: the claims above, which `apip-oidc-acl` reads;
- `kong.ctx.shared.authenticated_groups`: the value of `groups_claim` (default `groups`). Kong's bundled `acl` plugin uses it when the claim is a list and no consumer is set: with `allow = [ "admins" ]`, only users whose groups list `admins` pass. With a consumer, `acl` checks that consumer's ACL groups unless its `always_use_authenticated_groups` is `true`.

### Consumers

With `consumer_claim` (for example `preferred_username` or `sub`), the request runs as the Kong consumer whose `consumer_by` field (by default `username`, then `custom_id`; also `id`) equals that claim, so per-consumer plugins such as `rate-limiting` apply to OIDC users. A token whose claim matches no consumer gets 403, unless `consumer_optional` is set. Lookups are cached: a consumer created for a user who was already refused matches within 5 s, and a renamed consumer within 60 s; a deleted or renamed consumer never matches its old value.

### Sessions

`session_storage` decides where the code flow's sessions live:

- `cookie` (default): the whole session, tokens included, in an encrypted cookie, split into several cookies when the tokens are large. There is no server state, so logout cannot revoke a copy of the cookie.
- `shm`: in the `lua_shared_dict` named by `session_shm_zone` (default `sessions`), which the operator declares, for example `KONG_NGINX_HTTP_LUA_SHARED_DICT="sessions 10m"`. A session works only on the node that created it, and a full dict evicts the oldest sessions.
- `redis`: in Redis (`session_redis_*`), shared by every node.

With `shm` and `redis` the cookie carries only a session id, and logout deletes the session; a cookie copied before the session was last renewed stays valid for up to 10 s more. When the store cannot be reached, users are sent back to the provider and the login fails with a 500: sessions fail closed. A missing `shm` dict answers 500 and logs its name.

The cookie is encrypted with `session_secret`. Its default is a random secret generated when the plugin is configured and stored with it, so every worker and node reading that configuration shares it. In DB-less mode each node generates its own when it loads the declarative configuration, so set `session_secret` explicitly when several DB-less nodes serve the same logins.

### Caching

`apip-oidc` caches provider data in Kong's own cache, an LRU per worker in front of a shared dict per node, so it needs no nginx configuration:

| Data | Field (0 turns it off) | Default | Notes |
| --- | --- | --- | --- |
| Discovery document | `discovery_cache_ttl` | 3600 s | The code flow fetches it only when it redirects to the provider, handles the callback or logs out; requests with a session never call the provider |
| Signing keys, by key id | `jwks_cache_ttl` | 3600 s | A key the provider removes keeps validating tokens until then |
| Refetch on an unknown key id | `jwks_refresh_min_interval` | 30 s | At most one refetch per interval and node, whether or not it succeeds. A new key works on its first token unless the keys were fetched less than an interval ago |
| Introspection answers | `introspection_cache_ttl` | 0, off | Only `active` answers, never past the token's `exp`. A cached answer keeps a revoked token working that long; 60 s is a reasonable value |

While the provider cannot be reached, Kong keeps serving an expired discovery document or key set, 30 s at a time (`db_resurrect_ttl`), so logins and bearer tokens keep working through an outage; a key removed during the outage also keeps working until the provider is reachable again. Entries fetched with `ssl_verify = false` are kept apart and never serve a route that verifies. In DB-less mode, loading a new configuration empties the cache.

`lua-resty-openidc`'s own caches, in the `lua_shared_dict`s `discovery`, `jwks`, `introspection` and `jwt_verification`, are not needed. The plugin never uses `jwt_verification`, which on 1.8.0 skips the audience and issuer checks on a hit.

### Parameters

| Parameter | Default | Required | Description |
| --- | --- | --- | --- |
| `name` | | yes | Plugin name, `apip-oidc` |
| `config.client_id` | | yes | OIDC client ID |
| `config.client_secret` | | yes | OIDC client secret. Accepts a vault reference such as `{vault://env/oidc-client-secret}` |
| `config.discovery` | | yes | The provider's discovery URL (`.../.well-known/openid-configuration`) |
| `config.redirect_uri` | | when `unauth_action` is `auth` and `bearer_only` is false | Where the provider sends the browser back after login: a path (`/callback`, on the same host) or an `http(s)` URL. The path must reach a route where `apip-oidc` runs, and must be registered with the provider |
| `config.scope` | `openid` | no | Scopes to request; must contain `openid` |
| `config.ssl_verify` | `true` | no | Verify the provider's TLS certificate. Upstream defaulted to off |
| `config.session_secret` | random | no | Base64 secret for the session cookie. The default is generated when the plugin is configured; set it yourself when several DB-less nodes serve the same logins. Accepts a vault reference |
| `config.session_storage` | `cookie` | no | Where login sessions live. `cookie` keeps the whole session, tokens included, in the encrypted cookie: no server state, but logout cannot revoke a copied cookie, and large tokens split it into several cookies. `shm` keeps it in a `lua_shared_dict` on each node (declare it, for example `KONG_NGINX_HTTP_LUA_SHARED_DICT="sessions 10m"` for the default `session_shm_zone`; a session then works only on the node that created it, and a full dict evicts the oldest sessions). `redis` keeps it in Redis, shared by every node. With `shm` and `redis` the cookie carries only a session id, and logout deletes the session (a cookie copied before the session was last renewed stays valid for up to 10 s more). When the store cannot be reached, users with a session are sent back to the provider and the login fails with a 500: sessions fail closed |
| `config.session_shm_zone` | `sessions` | no | The `lua_shared_dict` for `session_storage = shm` |
| `config.session_redis_host`, `config.session_redis_port` | `127.0.0.1`, `6379` | no | Redis for `session_storage = redis` |
| `config.session_redis_username`, `config.session_redis_password` | | no | Redis ACL credentials; accept vault references |
| `config.session_redis_database` | `0` | no | Redis database number |
| `config.session_redis_prefix` | | no | Prefix for the session keys |
| `config.session_redis_ssl`, `config.session_redis_ssl_verify`, `config.session_redis_server_name` | `false`, `true`, none | no | TLS to Redis |
| `config.timeout` | | no | Timeout of calls to the provider, in milliseconds |
| `config.token_endpoint_auth_method` | `client_secret_post` | no | `client_secret_basic`, `client_secret_post` or `client_secret_jwt` |
| `config.introspection_endpoint` | | no | Token introspection endpoint; bearer tokens are introspected when it is set |
| `config.introspection_endpoint_auth_method` | | no | `client_secret_basic`, `client_secret_post` or `client_secret_jwt` |
| `config.introspection_cache_ttl` | `0` | no | Seconds to cache an active introspection answer, never past the token's `exp`; `0` turns the cache off. A cached answer keeps a revoked token working that long; `60` is a reasonable value when the provider is slow or rate-limited |
| `config.discovery_cache_ttl` | `3600` | no | Seconds to cache the discovery document per node; `0` turns the cache off |
| `config.jwks_cache_ttl` | `3600` | no | Seconds to cache the provider's signing keys per node. A key the provider removes keeps validating tokens until then, or for as long as the provider cannot be reached. `0` turns the cache off |
| `config.jwks_refresh_min_interval` | `30` | no | A bearer JWT signed with a key that is not in the cached set refetches the keys at most once per this many seconds per node, whether or not the fetch succeeds. A new key works on its first token unless the keys were fetched less than this long ago, and unknown key ids cannot make every request call the provider |
| `config.bearer_only` | `false` | no | Only validate bearer tokens; never redirect to the provider |
| `config.validate_scope` | `false` | no | With introspection or `use_jwks`, require `config.scope` in the token's `scope` (403 otherwise) |
| `config.use_jwks` | `false` | no | With `introspection_endpoint`, verify bearer tokens as JWTs against the provider's keys instead of introspecting them |
| `config.realm` | `kong` | no | Realm in the `WWW-Authenticate` header |
| `config.logout_path` | `/logout` | no | Path that logs the user out |
| `config.redirect_after_logout_uri` | `/` | no | Where to send the user after logout |
| `config.redirect_after_logout_with_id_token_hint` | `false` | no | Add `id_token_hint` to the logout redirect |
| `config.post_logout_redirect_uri` | | no | `post_logout_redirect_uri` sent to the provider's end-session endpoint |
| `config.revoke_tokens_on_logout` | `false` | no | Revoke the tokens at the provider on logout |
| `config.unauth_action` | `auth` | no | Without a session: `auth` redirects to the provider, `deny` answers 401 |
| `config.recovery_page_path` | | no | Where to redirect when authentication fails with an error other than 401 |
| `config.filters`, `config.ignore_auth_filters` | | no | Comma-separated Lua patterns of paths that skip authentication |
| `config.userinfo_header_name` | `X-USERINFO` | no | Upstream header carrying the userinfo (base64 JSON) |
| `config.id_token_header_name` | `X-ID-Token` | no | Upstream header carrying the ID token claims (base64 JSON) |
| `config.access_token_header_name` | `X-Access-Token` | no | Upstream header carrying the access token |
| `config.access_token_as_bearer` | `false` | no | Send the access token as `Bearer <token>` |
| `config.disable_userinfo_header` | `false` | no | Do not send the userinfo header |
| `config.disable_id_token_header` | `false` | no | Do not send the ID token header |
| `config.disable_access_token_header` | `false` | no | Do not send the access token header |
| `config.groups_claim` | `groups` | no | Claim whose value goes to `kong.ctx.shared.authenticated_groups` |
| `config.consumer_claim` | | no | Claim that names a Kong consumer, for example `preferred_username` or `sub`. When set, the request runs as that consumer, so per-consumer plugins such as `rate-limiting` apply, and a token with no matching consumer gets 403 |
| `config.consumer_by` | `[ "username", "custom_id" ]` | no | Consumer fields compared with the claim, in order: `id`, `username`, `custom_id`. Lookups are cached: a consumer created for a user who was already refused matches within 5 s, and a renamed consumer matches its new value within 60 s; a deleted or renamed consumer never matches its old value |
| `config.consumer_optional` | `false` | no | Let a token with no matching consumer through, without a consumer |
| `config.skip_already_auth_requests` | `false` | no | Skip requests a higher-priority plugin already authenticated |
| `config.bearer_jwt_auth_enable` | `false` | no | Accept a JWT in the `Authorization: Bearer` header, verified against the provider's keys; checks `iss`, `sub`, `aud`, `exp` and `iat` |
| `config.bearer_jwt_auth_allowed_auds` | `client_id` | no | `aud` values a bearer JWT may carry |
| `config.bearer_jwt_auth_signing_algs` | `[ "RS256" ]` | no | Signing algorithms accepted for bearer JWTs |
| `config.header_names`, `config.header_claims` | `[]` | no | Upstream headers to set from claims, pairwise; both lists must have the same length |
| `config.http_proxy`, `config.https_proxy` | | no | Proxy for calls to the provider (`https_proxy` takes an `http://` proxy URL) |

Flags are booleans (`true`/`false`); before `1.4.0.6` they were the strings `"yes"` and `"no"`.

### Examples

An application behind a login, with sessions in Redis:

```bash
curl -X POST http://localhost:8001/services/app/plugins \
    --data name=apip-oidc \
    --data config.client_id=kong \
    --data config.client_secret='{vault://env/oidc-client-secret}' \
    --data config.discovery=https://idp.example.com/realms/apip/.well-known/openid-configuration \
    --data config.redirect_uri=/callback \
    --data config.session_storage=redis \
    --data config.session_redis_host=redis.internal
```

An API that accepts bearer JWTs for the audience `orders`, and runs each user as their Kong consumer:

```bash
curl -X POST http://localhost:8001/services/orders/plugins \
    --data name=apip-oidc \
    --data config.client_id=kong \
    --data config.client_secret='{vault://env/oidc-client-secret}' \
    --data config.discovery=https://idp.example.com/realms/apip/.well-known/openid-configuration \
    --data config.bearer_jwt_auth_enable=true \
    --data config.bearer_jwt_auth_allowed_auds=orders \
    --data config.unauth_action=deny \
    --data config.consumer_claim=preferred_username
```

An API that introspects opaque tokens, caching answers for 60 s:

```bash
curl -X POST http://localhost:8001/services/reports/plugins \
    --data name=apip-oidc \
    --data config.client_id=kong \
    --data config.client_secret='{vault://env/oidc-client-secret}' \
    --data config.discovery=https://idp.example.com/realms/apip/.well-known/openid-configuration \
    --data config.introspection_endpoint=https://idp.example.com/realms/apip/protocol/openid-connect/token/introspect \
    --data config.introspection_endpoint_auth_method=client_secret_basic \
    --data config.introspection_cache_ttl=60 \
    --data config.bearer_only=true
```

## apip-oidc-acl

Allows a request only when the user's roles pass a whitelist, or a blacklist. Put it on the same route or service as `apip-oidc`; it runs after it (priority 950, `apip-oidc` 1000).

The roles come from the claims `apip-oidc` authenticated on this request: the userinfo (else the ID token) in the authorization code flow, the introspection result, or the verified bearer JWT. `apip-oidc` keeps them in `kong.ctx.shared`, so no request header is involved and a client cannot supply its own roles. A request `apip-oidc` did not authenticate, such as a path in its `filters`, gets 403.

```bash
curl -X POST http://localhost:8001/services/{ID}/plugins \
    --data "name=apip-oidc-acl" \
    --data "config.whitelist=admin" \
    --data "config.whitelist=user"
```

### apip-oidc-acl parameters

| Parameter | Default | Required | Description |
| --- | --- | --- | --- |
| `whitelist` | none | one of | Roles allowed to pass; a user with none of them gets 403 |
| `blacklist` | none | one of | Roles rejected with 403; every other user passes |
| `roles_claim` | `realm_access.roles` | yes | Where the roles are in the claims, as a dotted path. The value may be a list of names or a string of names separated by commas or spaces (for example `scope`). The default is Keycloak's realm roles |

Upstream's `userinfo_header_name` is gone, since the roles no longer come from a header.

## Development

Specs run with [Pongo](https://github.com/Kong/kong-pongo) against `veecode/kong`, through the adapter in [apip-plugins](https://github.com/veecode-gateway/apip-plugins/tree/main/tools/pongo):

```bash
../../tools/pongo/apip-pongo lint
../../tools/pongo/apip-pongo run
../../tools/pongo/apip-pongo down
```

The provider specs (`spec/**/2*_spec.lua`, `spec/apip-oidc/3*_spec.lua`) run against [mock-oauth2-server](https://github.com/navikt/mock-oauth2-server), a fake OpenID provider that Pongo starts as a dependency (`.pongo/mockoauth2.yml`), and Redis. They cover the authorization code flow, sessions on several workers and in each storage, logout, token renewal, bearer JWTs, introspection, consumer mapping, key rotation, and the number of requests that reach the provider. `spec/apip-oidc/05-readme_spec.lua` fails when a configuration field is missing from this README.

## License

Copyright 2017-2024 Nokia, Revomatico and the kong-oidc contributors (see [AUTHORS](AUTHORS))
Copyright 2022 Pravin Rahangdale
Copyright 2026 VeeCode

Licensed under the Apache License, Version 2.0; see [LICENSE](LICENSE) and [NOTICE](NOTICE).
