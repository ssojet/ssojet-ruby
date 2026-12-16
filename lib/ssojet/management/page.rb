# frozen_string_literal: true

require_relative "../errors"

module SSOJet
  module Management
    # One page of a cursor-paginated list. Enumerable over its items.
    class Page
      include Enumerable

      attr_reader :data
      # Pass as +cursor:+ to fetch the next page; nil on the last page.
      attr_reader :next_cursor

      def initialize(data, next_cursor)
        @data = data.freeze
        @next_cursor = next_cursor
        freeze
      end

      def each(&) = data.each(&)
      def size = data.size
      alias length size
      def empty? = data.empty?
      def has_more? = !next_cursor.nil? # rubocop:disable Naming/PredicatePrefix

      def inspect = "#<SSOJet::Management::Page size=#{size} has_more=#{has_more?}>"

      # An Enumerator over every item of every page, fetching pages lazily as
      # it is iterated: <tt>fetch</tt> takes a cursor (nil first) and returns a
      # Page. Stops on an empty page or no cursor; a repeated cursor raises.
      def self.enumerate(&)
        Enumerator.new do |yielder|
          cursor = nil
          seen = {}
          loop do
            page = yield(cursor)
            page.each { |item| yielder << item }
            break if page.next_cursor.nil? || page.empty?
            if seen[page.next_cursor]
              raise ManagementApiError.new("SSOJet returned a pagination cursor twice", status: 200,
                                                                                        code: "pagination_loop")
            end

            seen[page.next_cursor] = true
            cursor = page.next_cursor
          end
        end
      end
    end
  end
end
