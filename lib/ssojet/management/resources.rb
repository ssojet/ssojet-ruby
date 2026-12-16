# frozen_string_literal: true

require_relative "support"
require_relative "models"
require_relative "page"

module SSOJet
  module Management
    # Base of the resource groups (client.users, client.organizations, ...).
    class Resource
      include Models

      def initialize(client)
        @client = client
      end

      S = Support

      def inspect = "#<#{self.class.name}>"

      private

      def call(method, path, **)
        @client.request(method, path, **)
      end

      def page(data, model, *keys)
        Page.new(S.list_of(data, *keys).map { model.from_api(_1) }, S.next_cursor(data))
      end

      def require_name(name)
        raise ConfigError, "name is required" unless name.is_a?(String) && !name.strip.empty?

        name.strip
      end

      def require_update(body)
        raise ConfigError, "update needs at least one field" if body.empty?

        body
      end

      def https_url(url)
        raise ConfigError, "url must be an https URL" unless url.is_a?(String) && url.start_with?("https://")

        url
      end
    end

    # Users of the environment.
    class Users < Resource
      # One page of users. +limit+ 1-500 (SSOJet's default is 10).
      def list(limit: nil, cursor: nil, email: nil, search: nil, search_field: nil)
        data = call("GET", "/users", query: { limit: S.check_limit(limit, 500), cursor: cursor, email: email,
                                              search: search, search_field: search_field })
        page(data, User, "users")
      end

      # Every user, as an Enumerator that fetches pages as it is iterated.
      def all(limit: nil, email: nil, search: nil, search_field: nil)
        Page.enumerate do |cursor|
          list(limit: limit, cursor: cursor, email: email, search: search, search_field: search_field)
        end
      end

      def get(user_id)
        User.from_api(S.expect_object(call("GET", S.path("/users/{user_id}", user_id: user_id)), "get user"))
      end

      def create(email:, first_name: nil, last_name: nil, phone: nil, avatar_url: nil, is_active: nil,
                 user_metadata: nil)
        raise ConfigError, "email is required" unless email.is_a?(String) && !email.strip.empty?

        body = { "email" => email.strip, "first_name" => first_name, "last_name" => last_name, "phone" => phone,
                 "avatar_url" => avatar_url, "is_active" => is_active, "user_metadata" => user_metadata&.to_h }
        User.from_api(S.expect_object(call("POST", "/users", json: body.compact), "create user"))
      end

      # Updates the given fields; arguments left nil are not sent.
      def update(user_id, email: nil, first_name: nil, last_name: nil, phone: nil, avatar_url: nil, is_active: nil,
                 user_metadata: nil)
        body = require_update({ "email" => email, "first_name" => first_name, "last_name" => last_name,
                                "phone" => phone, "avatar_url" => avatar_url, "is_active" => is_active,
                                "user_metadata" => user_metadata&.to_h }.compact)
        data = call("PUT", S.path("/users/{user_id}", user_id: user_id), json: body)
        User.from_api(S.expect_object(data, "update user"))
      end

      def delete(user_id)
        S.check_applied(call("DELETE", S.path("/users/{user_id}", user_id: user_id)), "deleting the user")
        nil
      end

      # The organizations the user belongs to, with the user's roles in each.
      def list_organizations(user_id)
        data = call("GET", S.path("/users/{user_id}/tenants", user_id: user_id))
        S.list_of(data, "tenants").map { OrganizationMembership.from_api(_1) }
      end

      # The user's roles, grouped by organization.
      def list_roles(user_id)
        data = call("GET", S.path("/users/{user_id}/roles", user_id: user_id))
        S.list_of(data, "tenants").map { OrganizationMembership.from_api(_1) }
      end

      # The user's permissions, as the roles (with permission names) held in each organization.
      def list_permissions(user_id)
        data = call("GET", S.path("/users/{user_id}/permissions", user_id: user_id))
        S.list_of(data, "tenants").map { OrganizationMembership.from_api(_1) }
      end

      # Sets the user's roles in one organization.
      def assign_roles(user_id, organization_id:, role_ids:)
        @client.organizations.assign_member_roles(organization_id, user_id, role_ids)
      end
    end

    # Organizations (SSOJet's API and dashboard call them tenants).
    class Organizations < Resource
      TENANT_ADMIN_ROLES = %w[owner admin sys_owner sys_admin].freeze
      ACTIVE_MEMBER_STATUSES = %w[active verified].freeze

      # One page of organizations, newest first. +limit+ 1-500.
      def list(limit: nil, cursor: nil, search: nil, search_field: nil)
        data = call("GET", "/tenants", query: { limit: S.check_limit(limit, 500), cursor: cursor, search: search,
                                                search_field: search_field })
        page(data, Organization, "tenants")
      end

      def all(limit: nil, search: nil, search_field: nil)
        Page.enumerate { |cursor| list(limit: limit, cursor: cursor, search: search, search_field: search_field) }
      end

      def get(organization_id)
        data = call("GET", org_path("", organization_id))
        Organization.from_api(S.expect_object(data, "get organization"))
      end

      # +name+ is unique (stored lower-cased); at least one email domain is required.
      def create(name:, domains:, display_name: nil, external_id: nil, metadata: nil, owner_user_ids: nil,
                 allow_profiles_outside_organization: nil)
        body = { "name" => require_name(name), "domains" => S.ids(domains, "domains"), "display_name" => display_name,
                 "external_id" => external_id, "metadata" => metadata&.to_h,
                 "user_ids" => owner_user_ids && !owner_user_ids.empty? ? S.ids(owner_user_ids, "owner_user_ids") : nil,
                 "rules" => rules(allow_profiles_outside_organization) }
        Organization.from_api(S.expect_object(call("POST", "/tenants", json: body.compact), "create organization"))
      end

      def update(organization_id, name: nil, domains: nil, display_name: nil, external_id: nil, metadata: nil,
                 allow_profiles_outside_organization: nil)
        body = require_update({ "name" => name, "domains" => domains && S.ids(domains, "domains"),
                                "display_name" => display_name, "external_id" => external_id,
                                "metadata" => metadata&.to_h,
                                "rules" => rules(allow_profiles_outside_organization) }.compact)
        data = call("PUT", org_path("", organization_id), json: body)
        Organization.from_api(S.expect_object(data, "update organization"))
      end

      def delete(organization_id)
        S.check_applied(call("DELETE", org_path("", organization_id)), "deleting the organization")
        nil
      end

      # One page of members with their roles. +limit+ 1-50.
      def list_members(organization_id, limit: nil, cursor: nil)
        data = call("GET", org_path("/users/list", organization_id),
                    query: { limit: S.check_limit(limit, 50), cursor: cursor })
        members = S.list_of(data, "users").map { Member.from_api(_1, organization_id) }.uniq(&:id)
        Page.new(members, S.next_cursor(data))
      end

      def all_members(organization_id, limit: nil)
        Page.enumerate { |cursor| list_members(organization_id, limit: limit, cursor: cursor) }
      end

      # Adds existing users as active members, with no roles.
      def add_members(organization_id, user_ids)
        data = call("POST", org_path("/users", organization_id), json: { "user_ids" => S.ids(user_ids, "user_ids") })
        S.check_applied(data, "adding the members")
        nil
      end

      # Removes members (and any pending invitation of theirs). Removing the
      # last owner raises ConflictError with code "last_owner".
      def remove_members(organization_id, user_ids)
        data = call("DELETE", org_path("/users", organization_id),
                    json: { "user_ids" => S.ids(user_ids, "user_ids") })
        S.check_applied(data, "removing the members")
        nil
      end

      # The roles a user holds in an organization.
      def get_member_roles(organization_id, user_id)
        data = call("GET", member_roles_path(organization_id, user_id))
        S.list_of(data, "roles").map { Role.from_api(_1) }
      end

      # Sets a member's roles in an organization.
      def assign_member_roles(organization_id, user_id, role_ids)
        data = call("POST", member_roles_path(organization_id, user_id),
                    json: { "role_ids" => S.ids(role_ids, "role_ids"), "tenant_id" => organization_id })
        S.check_applied(data, "assigning the roles")
        nil
      end

      # True when the user is an active member with an owner or admin role,
      # the rule SSOJet itself applies. Do not use a token's +tenants+ claim
      # for this: it is a snapshot from sign-in and includes pending invitations.
      def admin?(organization_id, user_id)
        S.segment(user_id, "user_id")
        member = all_members(organization_id).find { _1.id == user_id }
        return false unless member && ACTIVE_MEMBER_STATUSES.include?(member.status)

        member.roles.any? { TENANT_ADMIN_ROLES.include?(_1.name.strip.downcase) }
      end

      private

      def org_path(suffix, organization_id)
        S.path("/tenants/{organization_id}#{suffix}", organization_id: organization_id)
      end

      def member_roles_path(organization_id, user_id)
        S.path("/tenants/{organization_id}/users/{user_id}/roles", organization_id: organization_id, user_id: user_id)
      end

      def rules(allow)
        allow.nil? ? nil : { "allow_profiles_outside_tenant" => allow }
      end
    end

    # Organization invitations.
    class Invitations < Resource
      # Invites someone. SSOJet's invitation email is sent by default.
      # +invitee+ and +inviter+ are email strings or Models::Person.
      def create(organization_id, invitee:, inviter:, role_ids:, expires_in_minutes: nil, send_email: true)
        unless expires_in_minutes.nil? || (expires_in_minutes.is_a?(Integer) && expires_in_minutes.positive?)
          raise ConfigError, "expires_in_minutes must be a positive integer"
        end

        body = { "invitee" => person(invitee, "invitee"), "inviter" => person(inviter, "inviter"),
                 "role_ids" => S.ids(role_ids, "role_ids"), "expire_in_minutes" => expires_in_minutes,
                 "send_invitation_email" => send_email }.compact
        data = call("POST", path(organization_id), json: body)
        CreatedInvitation.from_api(S.expect_object(data, "create invitation"))
      end

      # One page of invitations, newest first. +limit+ 1-50.
      def list(organization_id, status: "pending", limit: nil, cursor: nil)
        data = call("GET", path(organization_id),
                    query: { status: status, limit: S.check_limit(limit, 50), cursor: cursor })
        page(data, Invitation, "invitation", "invitations")
      end

      def all(organization_id, status: "pending", limit: nil)
        Page.enumerate { |cursor| list(organization_id, status: status, limit: limit, cursor: cursor) }
      end

      # Sends the invitation again with a new link; the old link stops working.
      def resend(organization_id, invitation_id)
        S.segment(invitation_id, "invitation_id")
        data = call("POST", path(organization_id, "/resend"), json: { "invitation_id" => invitation_id })
        CreatedInvitation.from_api(S.expect_object(data, "resend invitation"))
      end

      def revoke(organization_id, invitation_id)
        S.segment(invitation_id, "invitation_id")
        data = call("DELETE", path(organization_id), query: { invitation_id: invitation_id })
        S.check_applied(data, "revoking the invitation")
        nil
      end

      # Accepts an invitation on the invitee's behalf with the token from the link.
      def accept(organization_id, invitation_id:, invitation_token:)
        S.segment(invitation_id, "invitation_id")
        S.segment(invitation_token, "invitation_token")
        data = call("POST", path(organization_id, "/accept"),
                    form: { "invitation_id" => invitation_id, "invitation_token" => invitation_token },
                    include_client_id: false)
        InvitationAcceptance.from_api(S.expect_object(data, "accept invitation"))
      end

      private

      def path(organization_id, suffix = "")
        S.path("/tenants/{organization_id}/invitations#{suffix}", organization_id: organization_id)
      end

      def person(value, name)
        person = value.is_a?(String) ? Person.new(email: value) : value
        unless person.is_a?(Person) && person.email.is_a?(String) && !person.email.strip.empty?
          raise ConfigError, "#{name} email is required"
        end

        person.to_api
      end
    end

    # Roles of the environment.
    class Roles < Resource
      # One page of roles. +limit+ 1-50.
      def list(limit: nil, cursor: nil)
        page(call("GET", "/roles", query: { limit: S.check_limit(limit, 50), cursor: cursor }), Role, "roles")
      end

      def all(limit: nil)
        Page.enumerate { |cursor| list(limit: limit, cursor: cursor) }
      end

      def get(role_id)
        Role.from_api(S.expect_object(call("GET", S.path("/roles/{role_id}", role_id: role_id)), "get role"))
      end

      def create(name:, description: nil, is_active: true, permission_ids: nil)
        body = { "name" => require_name(name), "description" => description, "is_active" => is_active,
                 "permission_ids" => permission_ids&.to_a }.compact
        Role.from_api(S.expect_object(call("POST", "/roles", json: body), "create role"))
      end

      def update(role_id, name: nil, description: nil, is_active: nil, permission_ids: nil)
        body = require_update({ "name" => name, "description" => description, "is_active" => is_active,
                                "permission_ids" => permission_ids&.to_a }.compact)
        data = call("PUT", S.path("/roles/{role_id}", role_id: role_id), json: body.merge("id" => role_id))
        Role.from_api(S.expect_object(data, "update role"))
      end

      def delete(role_id)
        S.check_applied(call("DELETE", S.path("/roles/{role_id}", role_id: role_id)), "deleting the role")
        nil
      end

      # Replaces the role's permissions.
      def set_permissions(role_id, permission_ids)
        S.segment(role_id, "role_id")
        data = call("PUT", "/roles/assignpermission",
                    json: { "id" => role_id, "permission_ids" => permission_ids.to_a })
        Role.from_api(S.expect_object(data, "assign role permissions"))
      end
    end

    # Permissions of the environment.
    class Permissions < Resource
      # One page of permissions. +limit+ 1-50.
      def list(limit: nil, cursor: nil)
        data = call("GET", "/permissions", query: { limit: S.check_limit(limit, 50), cursor: cursor })
        page(data, Permission, "permissions")
      end

      def all(limit: nil)
        Page.enumerate { |cursor| list(limit: limit, cursor: cursor) }
      end

      def get(permission_id)
        data = call("GET", S.path("/permissions/{permission_id}", permission_id: permission_id))
        Permission.from_api(S.expect_object(data, "get permission"))
      end

      def create(name:, description: nil, is_active: true, is_default: nil)
        body = { "name" => require_name(name), "description" => description, "is_active" => is_active,
                 "is_default" => is_default }.compact
        Permission.from_api(S.expect_object(call("POST", "/permissions", json: body), "create permission"))
      end

      def update(permission_id, name: nil, description: nil, is_active: nil)
        body = require_update({ "name" => name, "description" => description, "is_active" => is_active }.compact)
        data = call("PUT", S.path("/permissions/{permission_id}", permission_id: permission_id), json: body)
        Permission.from_api(S.expect_object(data, "update permission"))
      end

      def delete(permission_id)
        data = call("DELETE", S.path("/permissions/{permission_id}", permission_id: permission_id))
        S.check_applied(data, "deleting the permission")
        nil
      end
    end

    # SCIM directories of an organization, and what they provisioned (read-only).
    class Directories < Resource
      def list(organization_id, limit: nil, cursor: nil)
        data = call("GET", dir_path(organization_id), query: { limit: S.check_limit(limit, 100), cursor: cursor })
        page(data, Directory, "directories")
      end

      def all(organization_id, limit: nil)
        Page.enumerate { |cursor| list(organization_id, limit: limit, cursor: cursor) }
      end

      def get(organization_id, directory_id)
        data = call("GET", dir_path(organization_id, directory_id))
        Directory.from_api(S.expect_object(data, "get directory"))
      end

      def list_users(organization_id, directory_id, limit: nil, cursor: nil)
        data = call("GET", "#{dir_path(organization_id, directory_id)}/users",
                    query: { limit: S.check_limit(limit, 100), cursor: cursor })
        page(data, DirectoryUser, "users")
      end

      def all_users(organization_id, directory_id, limit: nil)
        Page.enumerate { |cursor| list_users(organization_id, directory_id, limit: limit, cursor: cursor) }
      end

      def get_user(organization_id, directory_id, user_id)
        data = call("GET", "#{dir_path(organization_id, directory_id)}/users/#{S.segment(user_id, 'user_id')}")
        DirectoryUser.from_api(S.expect_object(data, "get directory user"))
      end

      def list_groups(organization_id, directory_id, limit: nil, cursor: nil)
        data = call("GET", "#{dir_path(organization_id, directory_id)}/groups",
                    query: { limit: S.check_limit(limit, 100), cursor: cursor })
        page(data, DirectoryGroup, "groups")
      end

      def all_groups(organization_id, directory_id, limit: nil)
        Page.enumerate { |cursor| list_groups(organization_id, directory_id, limit: limit, cursor: cursor) }
      end

      def get_group(organization_id, directory_id, group_id)
        data = call("GET", "#{dir_path(organization_id, directory_id)}/groups/#{S.segment(group_id, 'group_id')}")
        DirectoryGroup.from_api(S.expect_object(data, "get directory group"))
      end

      private

      def dir_path(organization_id, directory_id = nil)
        base = S.path("/tenants/{organization_id}/directories", organization_id: organization_id)
        directory_id.nil? ? base : "#{base}/#{S.segment(directory_id, 'directory_id')}"
      end
    end

    # Sessions for the IT-admin portal, where an organization's administrator
    # sets up SSO and SCIM.
    class AdminPortal < Resource
      # A new portal session; +duration+ such as "30m", "1h", "7d".
      def create_session(organization_id, duration: "1h")
        data = call("POST", path(organization_id, "/admin-session"), json: { "duration" => S.check_duration(duration) })
        AdminPortalSession.from_api(S.expect_object(data, "create admin-portal session"))
      end

      def get_session(organization_id)
        data = call("GET", path(organization_id, "/admin-session"))
        AdminPortalSession.from_api(S.expect_object(data, "get admin-portal session"))
      end

      def revoke_session(organization_id)
        S.check_applied(call("DELETE", path(organization_id, "/admin-session")), "revoking the admin-portal session")
        nil
      end

      # A one-hour portal link for the organization's administrator.
      def generate_link(organization_id)
        data = call("GET", path(organization_id, "/portal/generate_link"))
        AdminPortalSession.from_api(S.expect_object(data, "generate admin-portal link"))
      end

      private

      def path(organization_id, suffix)
        S.path("/tenants/{organization_id}#{suffix}", organization_id: organization_id)
      end
    end

    # Webhook endpoints of the environment. Verify deliveries with SSOJet::Webhook.verify.
    class Webhooks < Resource
      def list
        S.list_of(call("GET", "/project/webhooks"), "webhooks").map { Models::Webhook.from_api(_1) }
      end

      # SSOJet generates the signing secret, returned in +secret+.
      def create(url:, events:)
        data = call("POST", "/project/webhooks", json: { "url" => https_url(url), "events" => S.ids(events, "events") })
        Models::Webhook.from_api(S.expect_object(data, "create webhook"))
      end

      # Replaces the endpoint's URL and events. +status+ is "enabled" or "disabled".
      def update(webhook_id, url:, events:, status: nil)
        body = { "url" => https_url(url), "events" => S.ids(events, "events"), "status" => status }.compact
        data = call("PUT", S.path("/project/webhooks/{webhook_id}", webhook_id: webhook_id), json: body)
        Models::Webhook.from_api(S.expect_object(data, "update webhook"))
      end

      def delete(webhook_id)
        data = call("DELETE", S.path("/project/webhooks/{webhook_id}", webhook_id: webhook_id))
        S.check_applied(data, "deleting the webhook")
        nil
      end

      # Sends one signed sample event (default: the endpoint's first event).
      def test(webhook_id, event: nil)
        data = call("POST", S.path("/project/webhooks/{webhook_id}/test", webhook_id: webhook_id),
                    json: { "event" => event }.compact)
        WebhookTestResult.from_api(S.expect_object(data, "test webhook"))
      end
    end

    # Customer-facing events (the audit log). Event logging must be enabled
    # for the environment, or SSOJet answers 404.
    class Events < Resource
      # One page of events, newest first. +limit+ 1-100. +events+ filters by
      # name; +since+/+until_time+ are Times or RFC 3339 strings.
      def list(events: nil, organization_id: nil, user_id: nil, status: nil, email: nil, search: nil,
               session_id: nil, since: nil, until_time: nil, limit: nil, cursor: nil)
        names = events.nil? ? nil : Array(events)
        data = call("GET", "/events", query: { event: names, tenant_id: organization_id, user_id: user_id,
                                               status: status, email: email, search: search, session_id: session_id,
                                               from: since, to: until_time, limit: S.check_limit(limit, 100),
                                               cursor: cursor })
        page(data, Event, "events")
      end

      def all(**filters)
        Page.enumerate { |cursor| list(**filters, cursor: cursor) }
      end

      def get(event_id)
        Event.from_api(S.expect_object(call("GET", S.path("/events/{event_id}", event_id: event_id)), "get event"))
      end
    end
  end
end
