# frozen_string_literal: true

# Stands in for an app's own Rack session, recording renewals.
class FakeSession
  class << self
    attr_accessor :last
  end

  attr_reader :options

  def initialize(app)
    @app = app
    @options = {}
    self.class.last = self
  end

  def call(env)
    env["rack.session"] = { "cart" => "full" }
    env["rack.session.options"] = @options
    @app.call(env)
  end
end
