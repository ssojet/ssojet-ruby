# frozen_string_literal: true

require "simplecov"
SimpleCov.start do
  enable_coverage :branch
  add_filter "/spec/"
  track_files "{lib,config}/**/*.rb"
  minimum_coverage line: 90
end

require "webmock/rspec"
require "ssojet"
require_relative "support/mock_provider"
require_relative "support/helpers"

WebMock.disable_net_connect!

RSpec.configure do |config|
  config.expect_with(:rspec) { |c| c.syntax = :expect }
  config.mock_with(:rspec) { |m| m.verify_partial_doubles = true }
  config.disable_monkey_patching!
  config.order = :random
  config.include SpecHelpers
  Kernel.srand config.seed
end
