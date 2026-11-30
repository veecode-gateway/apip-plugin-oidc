# Changelog

All changes to the VeeCode APIP fork of [revomatico/kong-oidc](https://github.com/revomatico/kong-oidc), itself a fork of [nokia/kong-oidc](https://github.com/nokia/kong-oidc). Both upstreams are archived. This fork starts from revomatico's `v1.4.0-1` (commit `1b67d1a`); the handler `VERSION` stays upstream's `1.3.0`.

## 1.4.0.1

First release as `apip-plugin-oidc`.

### Security

- `ssl_verify` now defaults to `yes`: the plugin checks the TLS certificate of the OpenID provider (discovery, token, userinfo, introspection and JWKS calls). Upstream defaulted to `no`. Set `ssl_verify = "no"` only for a provider you reach over a trusted network.

### Changed

- Kong plugin name is `apip-oidc` (was `oidc`, with schema name `kong-oidc`). Enable it with `KONG_PLUGINS=bundled,apip-oidc`.
- Rock renamed from `kong-plugin-oidc` to `apip-plugin-oidc`. It pins `lua-resty-openidc == 1.8.0-1` (was `~> 1.7.6-3`, which needs a `lua-resty-session` older than the one Kong 3.10 ships) and `lua-resty-jwt == 0.2.3-0`, the version Kong already ships.
- The handler's helper functions (`handle`, `make_oidc`, `introspect`, `verify_bearer_jwt`) are local; they were globals.

### Known issues

- `session_secret` does not work: the plugin writes it to `ngx.var.session_secret`, which Kong's nginx configuration does not define and `lua-resty-session` 4 does not read. Leave it unset. Inherited from upstream; to be fixed in a later release.

### Removed

- Upstream's Travis CI, Docker-based test environment and `luaunit` unit tests. The unit tests are ported to busted specs in `spec/apip-oidc/` and run with Pongo against `veecode/kong`.
