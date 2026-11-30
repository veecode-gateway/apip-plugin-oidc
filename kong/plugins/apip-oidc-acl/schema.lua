local typedefs = require "kong.db.schema.typedefs"

return {
  name = "apip-oidc-acl",
  fields = {
    { consumer = typedefs.no_consumer },
    { protocols = typedefs.protocols_http },
    {
      config = {
        type = "record",
        fields = {
          { whitelist = { type = "array", elements = { type = "string" }, required = false } },
          { blacklist = { type = "array", elements = { type = "string" }, required = false } },
          { roles_claim = { type = "string", required = true, default = "realm_access.roles" } },
        },
      },
    },
  },
  entity_checks = {
    { only_one_of = { "config.whitelist", "config.blacklist" } },
    { at_least_one_of = { "config.whitelist", "config.blacklist" } },
  },
}
