-- Every configuration field must be documented in README.md (PDR-0008 in
-- apip-plugins), so the reference cannot fall behind the schema.
local function readme()
  -- busted runs from Kong's directory; the README is two levels above this spec.
  local root = debug.getinfo(1, "S").source:match("^@(.*)/spec/[^/]+/[^/]+$")
  local fd = assert(io.open(root .. "/README.md"))
  local text = fd:read("*a")
  fd:close()
  return text
end

local function config_fields(schema)
  for _, field in ipairs(schema.fields) do
    if field.config then
      local names = {}
      for _, f in ipairs(field.config.fields) do
        names[#names + 1] = next(f)
      end
      return names
    end
  end
end


describe("README.md", function()
  local text = readme()

  for plugin, pattern in pairs({ ["apip-oidc"] = "`config.%s`", ["apip-oidc-acl"] = "`%s`" }) do
    it("documents every " .. plugin .. " configuration field", function()
      local missing = {}
      for _, name in ipairs(config_fields(require("kong.plugins." .. plugin .. ".schema"))) do
        if not text:find(pattern:format(name), 1, true) then
          missing[#missing + 1] = name
        end
      end
      assert.same({}, missing)
    end)
  end
end)
