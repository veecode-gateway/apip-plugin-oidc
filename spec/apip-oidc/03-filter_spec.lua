local filter = require "kong.plugins.apip-oidc.filter"
local mocks = require "spec.fixtures.oidc_mocks"


local function processes(filters, uri)
  ngx.var.uri = uri
  return filter.shouldProcessRequest({ filters = filters })
end


describe("apip-oidc: (filter)", function()
  before_each(mocks.setup)
  after_each(mocks.teardown)

  it("ignores requests that match a filter", function()
    local filters = { "^/pattern1$", "^/pattern2$" }
    assert.is_false(processes(filters, "/pattern1"))
    assert.is_false(processes(filters, "/pattern2"))
    assert.is_true(processes(filters, "/not_matching"))
  end)

  it("processes every request without filters", function()
    assert.is_true(processes(nil, "/pattern1"))
    assert.is_true(processes({}, "/pattern1"))
  end)

  describe("with prefix filters", function()
    local filters = {
      "^/auth$", "^/auth[^%w_%-%.~]",
      "^/arc$", "^/arc[^%w_%-%.~]",
      "^/projects/%d+/zeppelin[^%w_%-%.~]", "^/projects/%d+/zeppelin$",
    }

    it("ignores the prefix itself and paths below it", function()
      for _, uri in ipairs({ "/auth", "/auth/", "/arc", "/arc/", "/arc/de/triomphe",
                             "/arc?", "/arc?de=triomphe", "/projects/12/zeppelin",
                             "/projects/12/zeppelin/notebook" }) do
        assert.is_false(processes(filters, uri), uri)
      end
    end)

    it("processes paths that only start with the same letters", function()
      for _, uri in ipairs({ "/not_auth", "/process_this/arc", "/process_this/arc/de/triomphe",
                             "/process_this/architecture", "/architecture", "/archITACTURE",
                             "/arc123", "/arc-123", "/arc.123", "/arc_123", "/arc~123" }) do
        assert.is_true(processes(filters, uri), uri)
      end
    end)
  end)
end)
