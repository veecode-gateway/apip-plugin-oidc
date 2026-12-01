# apip-plugin-oidc

Two Kong Gateway plugins for OpenID Connect, in one rock:

- `apip-oidc` makes Kong a relying party (authorization code flow with sessions) and validates bearer tokens by introspection or as JWTs, on top of [`lua-resty-openidc`](https://github.com/zmartzone/lua-resty-openidc).
- `apip-oidc-acl` allows or denies requests by the user's roles in the claims `apip-oidc` authenticated. It only works on a route or service that also has `apip-oidc`; see [apip-oidc-acl](#apip-oidc-acl).

This is the [VeeCode APIP](https://github.com/veecode-gateway) fork of [revomatico/kong-oidc](https://github.com/revomatico/kong-oidc) (itself a fork of [nokia/kong-oidc](https://github.com/nokia/kong-oidc); both are archived) and of [pravin-raha/kong-plugin-oidc-acl](https://github.com/pravin-raha/kong-plugin-oidc-acl). The Kong plugin names are `apip-oidc` and `apip-oidc-acl` (upstream: `oidc` and `oidc-acl`); the rock is `apip-plugin-oidc`. Changes from upstream are in [CHANGELOG.md](CHANGELOG.md). The `apip-oidc` sections below are upstream's, updated for the new name and defaults.

**apip-oidc** is a plugin for [Kong](https://github.com/Kong/kong) implementing the
[OpenID Connect](http://openid.net/specs/openid-connect-core-1_0.html) Relying Party (RP) functionality.

It authenticates users against an OpenID Connect Provider using
[OpenID Connect Discovery](http://openid.net/specs/openid-connect-discovery-1_0.html)
and the Basic Client Profile (i.e. the Authorization Code flow).

It maintains sessions for authenticated users by leveraging `lua-resty-openidc` thus offering
a configurable choice between storing the session state in a client-side browser cookie or use
in of the server-side storage mechanisms `shared-memory|memcache|redis`.

> **Note:** at the moment, there is an issue using memcached/redis, probably due to session locking: the sessions freeze. Help to debug this is appreciated. I am currently using shared memory to store sessions.

It supports server-wide caching of resolved Discovery documents and validated Access Tokens.

It can be used as a reverse proxy terminating OAuth/OpenID Connect in front of an origin server so that
the origin server/services can be protected with the relevant standards without implementing those on
the server itself.

The introspection functionality adds capability for already authenticated users and/or applications that
already possess access token to go through kong. The actual token verification is then done by Resource Server.

## How does it work

The diagram below shows the message exchange between the involved parties.

![alt Kong OIDC flow](docs/kong_oidc_flow.png)

The `X-Userinfo` header contains the payload from the Userinfo Endpoint

```json
X-Userinfo: {"preferred_username":"alice","id":"60f65308-3510-40ca-83f0-e9c0151cc680","sub":"60f65308-3510-40ca-83f0-e9c0151cc680"}
```

The plugin also sets the `ngx.ctx.authenticated_credential` variable, which can be using in other Kong plugins:

```lua
ngx.ctx.authenticated_credential = {
    id = "60f65308-3510-40ca-83f0-e9c0151cc680",   -- sub field from Userinfo
    username = "alice"                             -- preferred_username from Userinfo
}
```

For successfully authenticated request, possible (anonymous) consumer identity set by higher priority plugin is cleared as part of setting the credentials.

The plugin will try to retrieve the user's groups from a field in the token (default `groups`) and set `kong.ctx.shared.authenticated_groups` so that Kong authorization plugins can make decisions based on the user's group membership. Kong's bundled `acl` plugin reads them when the claim is a list: with `config.allow = [ "admins" ]` on the same route, only users whose `groups_claim` lists `admins` pass. When `consumer_claim` maps the user to a consumer, `acl` checks that consumer's ACL groups instead, unless `config.always_use_authenticated_groups` is `true`.

## Dependencies

The rock pins its libraries to exact versions:

- [`lua-resty-openidc`](https://github.com/zmartzone/lua-resty-openidc/) `1.8.0-1`, the newest release that works with the `lua-resty-session` and `lua-resty-openssl` versions Kong 3.10 ships.
- [`lua-resty-jwt`](https://github.com/cdbattags/lua-resty-jwt) `0.2.3-0`, the version Kong already ships.

## Installation

The plugin ships in VeeCode APIP images through the `apip-plugins` bundle. To install it on another Kong 3.x:

```bash
luarocks install apip-plugin-oidc
export KONG_PLUGINS=bundled,apip-oidc,apip-oidc-acl
```

## Usage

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

### Enabling apip-oidc

To enable the plugin only for one service:

```http
POST /services/<service_id>/plugins/ HTTP/1.1
Host: localhost:8001
Content-Type: application/x-www-form-urlencoded
Cache-Control: no-cache

name=apip-oidc&config.client_id=kong-oidc&config.client_secret=29d98bf7-168c-4874-b8e9-9ba5e7382fa0&config.discovery=https%3A%2F%2F<oidc_provider>%2F.well-known%2Fopenid-configuration&config.redirect_uri=%2Fcallback
```

To enable the plugin globally:

```http
POST /plugins HTTP/1.1
Host: localhost:8001
Content-Type: application/x-www-form-urlencoded
Cache-Control: no-cache

name=apip-oidc&config.client_id=kong-oidc&config.client_secret=29d98bf7-168c-4874-b8e9-9ba5e7382fa0&config.discovery=https%3A%2F%2F<oidc_provider>%2F.well-known%2Fopenid-configuration&config.redirect_uri=%2Fcallback
```

A successful response:

```http
HTTP/1.1 201 Created
Date: Tue, 24 Oct 2017 19:37:38 GMT
Content-Type: application/json; charset=utf-8
Transfer-Encoding: chunked
Connection: keep-alive
Access-Control-Allow-Origin: *
Server: kong/0.11.0

{
    "created_at": 1508871239797,
    "config": {
        "client_id": "kong-oidc",
        "discovery": "https://<oidc_provider>/.well-known/openid-configuration",
        "scope": "openid",
        "redirect_uri": "/callback",
        "ssl_verify": true,
        "client_secret": "29d98bf7-168c-4874-b8e9-9ba5e7382fa0",
        "token_endpoint_auth_method": "client_secret_post"
    },
    "id": "58cc119b-e5d0-4908-8929-7d6ed73cb7de",
    "enabled": true,
    "name": "apip-oidc",
    "api_id": "32625081-c712-4c46-b16a-5d6d9081f85f"
}
```

### Upstream API request

For successfully authenticated request, the plugin will set upstream header `X-Credential-Identifier` to contain `sub` claim from user info, ID token or introspection result. Header `X-Anonymous-Consumer` is cleared.

The plugin adds a additional `X-Userinfo`, `X-Access-Token` and `X-Id-Token` headers to the upstream request, which can be consumer by upstream server. All of them are base64 encoded:

```http
GET / HTTP/1.1
Host: netcat:9000
Connection: keep-alive
X-Forwarded-For: 172.19.0.1
X-Forwarded-Proto: http
X-Forwarded-Host: localhost
X-Forwarded-Port: 8000
X-Real-IP: 172.19.0.1
Cache-Control: max-age=0
User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/61.0.3163.100 Safari/537.36
Upgrade-Insecure-Requests: 1
Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,image/apng,*/*;q=0.8
Accept-Encoding: gzip, deflate
Accept-Language: pl-PL,pl;q=0.8,en-US;q=0.6,en;q=0.4
Cookie: session=KOn1am4mhQLKazlCA.....
X-Userinfo: eyJnaXZlbl9uYW1lIjoixITEmMWaw5PFgcW7xbnEhiIsInN1YiI6ImM4NThiYzAxLTBiM2ItNDQzNy1hMGVlLWE1ZTY0ODkwMDE5ZCIsInByZWZlcnJlZF91c2VybmFtZSI6ImFkbWluIiwibmFtZSI6IsSExJjFmsOTxYHFu8W5xIYiLCJ1c2VybmFtZSI6ImFkbWluIiwiaWQiOiJjODU4YmMwMS0wYjNiLTQ0MzctYTBlZS1hNWU2NDg5MDAxOWQifQ==
X-Access-Token: eyJhbGciOiJSUzI1NiIsInR5cCIgOiAiSldUIiwia2lkIiA6ICJGenFSY0N1Ry13dzlrQUJBVng1ZG9sT2ZwTFhBNWZiRGFlVDRiemtnSzZRIn0.eyJqdGkiOiIxYjhmYzlkMC1jMjlmLTQwY2ItYWM4OC1kNzMyY2FkODcxY2IiLCJleHAiOjE1NDg1MTA4MjksIm5iZiI6MCwiaWF0IjoxNTQ4NTEwNzY5LCJpc3MiOiJodHRwOi8vMTkyLjE2OC4wLjk6ODA4MC9hdXRoL3JlYWxtcy9tYXN0ZXIiLCJhdWQiOlsibWFzdGVyLXJlYWxtIiwiYWNjb3VudCJdLCJzdWIiOiJhNmE3OGQ5MS01NDk0LTRjZTMtOTU1NS04NzhhMTg1Y2E0YjkiLCJ0eXAiOiJCZWFyZXIiLCJhenAiOiJrb25nIiwibm9uY2UiOiJmNGRkNDU2YzBjZTY4ZmFmYWJmNGY4ZDA3YjQ0YWE4NiIsImF1dGhfdGltZSI6…IiwibWFuYWdlLWFjY291bnQtbGlua3MiLCJ2aWV3LXByb2ZpbGUiXX19LCJzY29wZSI6Im9wZW5pZCBwcm9maWxlIGVtYWlsIiwiZW1haWxfdmVyaWZpZWQiOmZhbHNlLCJwcmVmZXJyZWRfdXNlcm5hbWUiOiJhZG1pbiJ9.GWuguFjSEDGxw_vbD04UMKxtai15BE2lwBO0YkSzp-NKZ2SxAzl0nyhZxpP0VTzk712nQ8f_If5-mQBf_rqEVnOraDmX5NOXP0B8AoaS1jsdq4EomrhZGqlWmuaV71Cnqrw66iaouBR_6Q0s8bgc1FpCPyACM4VWs57CBdTrAZ2iv8dau5ODkbEvSgIgoLgBbUvjRKz1H0KyeBcXlVSgHJ_2zB9q2HvidBsQEIwTP8sWc6er-5AltLbV8ceBg5OaZ4xHoramMoz2xW-ttjIujS382QQn3iekNByb62O2cssTP3UYC747ehXReCrNZmDA6ecdnv8vOfIem3xNEnEmQw
X-Id-Token: eyJuYmYiOjAsImF6cCI6ImtvbmciLCJpYXQiOjE1NDg1MTA3NjksImlzcyI6Imh0dHA6XC9cLzE5Mi4xNjguMC45OjgwODBcL2F1dGhcL3JlYWxtc1wvbWFzdGVyIiwiYXVkIjoia29uZyIsIm5vbmNlIjoiZjRkZDQ1NmMwY2U2OGZhZmFiZjRmOGQwN2I0NGFhODYiLCJwcmVmZXJyZWRfdXNlcm5hbWUiOiJhZG1pbiIsImF1dGhfdGltZSI6MTU0ODUxMDY5NywiYWNyIjoiMSIsInNlc3Npb25fc3RhdGUiOiJiNDZmODU2Ny0zODA3LTQ0YmMtYmU1Mi1iMTNiNWQzODI5MTQiLCJleHAiOjE1NDg1MTA4MjksImVtYWlsX3ZlcmlmaWVkIjpmYWxzZSwianRpIjoiMjI1ZDRhNDItM2Y3ZC00Y2I2LTkxMmMtOGNkYzM0Y2JiNTk2Iiwic3ViIjoiYTZhNzhkOTEtNTQ5NC00Y2UzLTk1NTUtODc4YTE4NWNhNGI5IiwidHlwIjoiSUQifQ==
```

The plugin removes these headers (and every `header_names` entry) from the incoming request before anything else, so the upstream only receives values the plugin set, never ones the client sent ([RFC 9700](https://www.rfc-editor.org/rfc/rfc9700) section 4.13). `Authorization` is kept.

### Standard OpenID Connect Scopes and Claims

The OpenID Connect Core 1.0 profile specifies the following standard scopes and claims:

| Scope     | Claim(s)                                                                                                                               |
| --------- | -------------------------------------------------------------------------------------------------------------------------------------- |
| `openid`  | `sub`. In an ID Token, `iss`, `aud`, `exp`, `iat` will also be provided.                                                               |
| `profile` | Typically claims like `name`, `family_name`, `given_name`, `middle_name`, `preferred_username`, `nickname`, `picture` and `updated_at` |
| `email`   | `email` and `email_verified` (_boolean_) indicating if the email address has been verified by the user                                 |

_Note that the `openid` scope is a mandatory designator scope._

#### Description of the standard claims

| Claim                | Type           | Description                                                                                                                                                 |
| -------------------- | -------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `iss`                | URI            | The Uniform Resource Identifier uniquely identifying the OpenID Connect Provider (_OP_)                                                                     |
| `aud`                | string / array | The intended audiences. For ID tokens, the identity token is one or more clients. For Access tokens, the audience is typically one or more Resource Servers |
| `nbf`                | integer        | _Not before_ timestamp in Unix Epoch time\*. May be omitted or set to 0 to indicate that the audience can disregard the claim                               |
| `exp`                | integer        | _Expires_ timestamp in Unix Epoch time\*                                                                                                                    |
| `name`               | string         | Preferred display name. Ex. `John Doe`                                                                                                                      |
| `family_name`        | string         | Last name. Ex. `Doe`                                                                                                                                        |
| `given_name`         | string         | First name. Ex. `John`                                                                                                                                      |
| `middle_name`        | string         | Middle name. Ex. `Donald`                                                                                                                                   |
| `nickname`           | string         | Nick name. Ex. `Johnny`                                                                                                                                     |
| `preferred_username` | string         | Preferred user name. Ex. `johdoe`                                                                                                                           |
| `picture`            | base64         | A Base-64 encoded picture (typically PNG or JPEG) of the subject                                                                                            |
| `updated_at`         | integer        | A timestamp in Unix Epoch time\*                                                                                                                            |

`*` (Seconds since January 1st 1970).

### Passing the Access token as a normal Bearer token

To pass the access token to the upstream server as a normal Bearer token, configure the plugin as follows:

| Key                                    | Value           |
| -------------------------------------- | --------------- |
| `config.access_token_header_name`      | `Authorization` |
| `config.access_token_as_bearer`        | `true`          |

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

The provider specs (`spec/**/20-provider_spec.lua`) run against [mock-oauth2-server](https://github.com/navikt/mock-oauth2-server), a fake OpenID provider that Pongo starts as a dependency (`.pongo/mockoauth2.yml`). They log in through the authorization code flow and validate bearer tokens as JWTs and by introspection.

## License

Copyright 2017-2024 Nokia, Revomatico and the kong-oidc contributors (see [AUTHORS](AUTHORS))
Copyright 2022 Pravin Rahangdale
Copyright 2026 VeeCode

Licensed under the Apache License, Version 2.0; see [LICENSE](LICENSE) and [NOTICE](NOTICE).
