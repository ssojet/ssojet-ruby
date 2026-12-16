# frozen_string_literal: true

module SSOJet
  module Management
    # Typed, immutable results of the Management API.
    #
    # Every model keeps the full response object in +raw+ so fields this SDK
    # does not model yet remain reachable. +raw+ and fields holding secrets
    # (webhook signing secrets, invitation links, admin-portal tokens) are left
    # out of +inspect+, so they do not end up in logs by accident.
    module Models
      # Readers for loosely-typed JSON.
      module Read
        module_function

        def str(data, *keys)
          keys.each do |key|
            value = data[key]
            return value if value.is_a?(String) && !value.empty?
          end
          ""
        end

        def opt(data, *keys)
          value = str(data, *keys)
          value.empty? ? nil : value
        end

        def bool(data, key, default: false)
          value = data[key]
          [true, false].include?(value) ? value : default
        end

        def int(data, key)
          value = data[key]
          value.is_a?(Integer) ? value : nil
        end

        def strs(value) = value.is_a?(Array) ? value.grep(String) : []
        def objs(value) = value.is_a?(Array) ? value.grep(Hash) : []
        def obj(value) = value.is_a?(Hash) ? value : {}
      end

      # Data.define plus a +raw+ member and an +inspect+ that hides +raw+ and +hidden+ fields.
      def self.model(*fields, hidden: [], &)
        Data.define(*fields, :raw) do
          define_method(:inspect) do
            shown = (fields - hidden).map { |f| "#{f}=#{public_send(f).inspect}" }
            "#<#{self.class.name} #{shown.join(' ')}>"
          end
          alias_method :to_s, :inspect
          class_eval(&) if block_given?
        end
      end

      # A role as it appears inside a membership or invitation.
      RoleRef = model(:id, :name, :permissions) do
        def self.from_api(data)
          new(id: Read.str(data, "role_id", "id"), name: Read.str(data, "role_name", "name"),
              permissions: Read.strs(data["permissions"]), raw: data)
        end
      end

      # An invitee or inviter.
      Person = Data.define(:email, :first_name, :last_name) do
        def initialize(email:, first_name: nil, last_name: nil) = super

        def to_api
          { "email" => email.strip, "first_name" => first_name, "last_name" => last_name }.compact
        end
      end

      # A user's membership as embedded in a user profile.
      UserOrganization = model(:organization_id, :name, :status, :roles) do
        def self.from_api(data)
          new(organization_id: Read.str(data, "tenant_id", "id"), name: Read.opt(data, "tenant_name", "name"),
              status: Read.opt(data, "status"), roles: Read.objs(data["roles"]).map { RoleRef.from_api(_1) },
              raw: data)
        end
      end

      User = model(:id, :email, :first_name, :last_name, :phone, :avatar_url, :is_active, :source,
                   :user_metadata, :organizations, :created_at, :modified_at, :last_login_at) do
        def self.from_api(data)
          new(id: Read.str(data, "id", "user_id"), email: Read.opt(data, "email"),
              first_name: Read.opt(data, "first_name"), last_name: Read.opt(data, "last_name"),
              phone: Read.opt(data, "phone"), avatar_url: Read.opt(data, "avatar_url"),
              is_active: Read.bool(data, "is_active", default: true), source: Read.opt(data, "source"),
              user_metadata: Read.obj(data["user_metadata"]),
              organizations: Read.objs(data["tenants"]).map { UserOrganization.from_api(_1) },
              created_at: Read.opt(data, "created_at"), modified_at: Read.opt(data, "modified_at"),
              last_login_at: Read.opt(data, "last_login_at"), raw: data)
        end
      end

      # An organization. SSOJet's API and dashboard call these tenants.
      Organization = model(:id, :name, :display_name, :domains, :external_id, :metadata, :directory_ids, :rules) do
        def self.from_api(data)
          new(id: Read.str(data, "id"), name: Read.str(data, "name"), display_name: Read.opt(data, "display_name"),
              domains: Read.strs(data["domains"]), external_id: Read.opt(data, "external_id"),
              metadata: Read.obj(data["metadata"]), directory_ids: Read.strs(data["directories_ids"]),
              rules: Read.obj(data["rules"]), raw: data)
        end
      end

      # An organization a user belongs to, with the user's roles in it.
      OrganizationMembership = model(:id, :name, :domains, :external_id, :is_active, :roles) do
        def self.from_api(data)
          new(id: Read.str(data, "id", "tenant_id"), name: Read.str(data, "name", "tenant_name"),
              domains: Read.strs(data["domains"]), external_id: Read.opt(data, "external_id"),
              is_active: Read.bool(data, "is_active", default: true),
              roles: Read.objs(data["roles"]).map { RoleRef.from_api(_1) }, raw: data)
        end
      end

      # A member of an organization. +status+ is "active", or "pending" for an invited user.
      Member = model(:id, :email, :first_name, :last_name, :status, :roles, :last_login_at, :created_at) do
        def self.from_api(data, organization_id)
          membership = Read.objs(data["tenants"]).find { Read.str(_1, "tenant_id") == organization_id } || {}
          status = [Read.str(membership, "status"), Read.str(data, "status")].find { !_1.empty? } || "active"
          new(id: Read.str(data, "id", "user_id"), email: Read.opt(data, "email"),
              first_name: Read.opt(data, "first_name"), last_name: Read.opt(data, "last_name"), status: status,
              roles: Read.objs(membership["roles"]).map { RoleRef.from_api(_1) },
              last_login_at: Read.opt(data, "last_login_at"), created_at: Read.opt(data, "created_at"), raw: data)
        end
      end

      Role = model(:id, :name, :description, :is_active, :permission_ids, :created_at, :modified_at) do
        def self.from_api(data)
          new(id: Read.str(data, "id", "role_id"), name: Read.str(data, "name", "role_name"),
              description: Read.opt(data, "description"), is_active: Read.bool(data, "is_active", default: true),
              permission_ids: Read.strs(data["permission_ids"]), created_at: Read.opt(data, "created_at"),
              modified_at: Read.opt(data, "modified_at"), raw: data)
        end
      end

      Permission = model(:id, :name, :description, :is_active, :created_at, :modified_at) do
        def self.from_api(data)
          new(id: Read.str(data, "id"), name: Read.str(data, "name"), description: Read.opt(data, "description"),
              is_active: Read.bool(data, "is_active", default: true), created_at: Read.opt(data, "created_at"),
              modified_at: Read.opt(data, "modified_at"), raw: data)
        end
      end

      # A pending invitation, as listed.
      Invitation = model(:id, :email, :status, :roles, :created_at, :modified_at) do
        def self.from_api(data)
          new(id: Read.str(data, "id"), email: Read.str(data, "email"), status: Read.str(data, "status"),
              roles: Read.objs(data["roles"]).map { RoleRef.from_api(_1) }, created_at: Read.opt(data, "created_at"),
              modified_at: Read.opt(data, "modified_at"), raw: data)
        end
      end

      # An invitation just created or re-sent. +invitation_url+ is the accept
      # link with its secret: anyone holding it can join the organization.
      CreatedInvitation = model(:id, :organization_id, :email, :role_ids, :expires_at, :email_sent, :invitation_url,
                                hidden: [:invitation_url]) do
        def self.from_api(data)
          new(id: Read.str(data, "invitation_id", "id"), organization_id: Read.str(data, "tenant_id"),
              email: Read.str(Read.obj(data["invitee"]), "email"), role_ids: Read.strs(data["role_ids"]),
              expires_at: Read.opt(data, "expires_at"), email_sent: data["send_invitation_email"] == true,
              invitation_url: Read.str(data, "invitation_url"), raw: data)
        end
      end

      InvitationAcceptance = model(:accepted, :invitation_id, :organization_id, :organization_name, :email,
                                   :member_name, :status, :login_url) do
        def self.from_api(data)
          new(accepted: data["accepted"] == true, invitation_id: Read.str(data, "invitation_id"),
              organization_id: Read.str(data, "tenant_id"), organization_name: Read.opt(data, "tenant_name"),
              email: Read.opt(data, "email"), member_name: Read.opt(data, "member_name"),
              status: Read.opt(data, "status"), login_url: Read.opt(data, "login_url"), raw: data)
        end
      end

      # A SCIM directory. +raw+ also holds its SCIM bearer tokens.
      Directory = model(:id, :organization_id, :name, :description, :provider, :status, :scim_base_url,
                        :last_sync_time, :created_at, :updated_at) do
        def self.from_api(data)
          new(id: Read.str(data, "id"), organization_id: Read.str(data, "tenant_id"), name: Read.opt(data, "name"),
              description: Read.opt(data, "description"), provider: Read.opt(data, "provider"),
              status: Read.opt(data, "status"), scim_base_url: Read.opt(data, "scim_base_url"),
              last_sync_time: Read.opt(data, "last_sync_time"), created_at: Read.opt(data, "created_at"),
              updated_at: Read.opt(data, "updated_at"), raw: data)
        end
      end

      # A user provisioned through SCIM (SCIM 2.0 core attribute names in +raw+).
      DirectoryUser = model(:id, :directory_id, :user_name, :display_name, :external_id, :active, :emails,
                            :primary_email, :given_name, :family_name) do
        def self.from_api(data)
          emails = Read.objs(data["emails"])
          primary = emails.find { _1["primary"] == true } || emails.first || {}
          name = Read.obj(data["name"])
          new(id: Read.str(data, "id"), directory_id: Read.str(data, "directory_id"),
              user_name: Read.opt(data, "userName"), display_name: Read.opt(data, "displayName"),
              external_id: Read.opt(data, "externalId"), active: Read.bool(data, "active", default: true),
              emails: emails.map { Read.str(_1, "value") }.reject(&:empty?), primary_email: Read.opt(primary, "value"),
              given_name: Read.opt(name, "givenName"), family_name: Read.opt(name, "familyName"), raw: data)
        end
      end

      DirectoryGroup = model(:id, :directory_id, :display_name, :external_id, :member_ids) do
        def self.from_api(data)
          new(id: Read.str(data, "id"), directory_id: Read.str(data, "directory_id"),
              display_name: Read.opt(data, "displayName"), external_id: Read.opt(data, "externalId"),
              member_ids: Read.objs(data["members"]).map { Read.str(_1, "value") }.reject(&:empty?), raw: data)
        end
      end

      # An IT-admin portal session. Send +url+ only to that organization's administrator.
      AdminPortalSession = model(:token, :url, :expires_at, hidden: %i[token url]) do
        def self.from_api(data)
          new(token: Read.str(data, "admin_session_token"), url: Read.str(data, "admin_sso_portal_url"),
              expires_at: Read.opt(data, "expiry_time"), raw: data)
        end
      end

      # A webhook endpoint. +secret+ is its signing secret: store it as a credential.
      Webhook = model(:id, :url, :events, :status, :is_active, :secret, :created_at, :updated_at, hidden: [:secret]) do
        def self.from_api(data)
          new(id: Read.str(data, "id"), url: Read.str(data, "url"), events: Read.strs(data["events"]),
              status: Read.opt(data, "status"), is_active: Read.bool(data, "is_active", default: true),
              secret: Read.str(data, "secret"), created_at: Read.opt(data, "created_at"),
              updated_at: Read.opt(data, "updated_at"), raw: data)
        end
      end

      # The outcome of one test delivery; +success+ means the endpoint answered 2xx.
      WebhookTestResult = model(:success, :event, :event_id, :status_code, :status, :response_body, :duration_ms,
                                :error) do
        def self.from_api(data)
          new(success: data["success"] == true, event: Read.str(data, "event"), event_id: Read.str(data, "event_id"),
              status_code: Read.int(data, "status_code"), status: Read.opt(data, "status"),
              response_body: Read.opt(data, "response_body"), duration_ms: Read.int(data, "duration_ms"),
              error: Read.opt(data, "error"), raw: data)
        end
      end

      # A customer-facing event (audit log entry).
      Event = model(:id, :name, :summary, :session_id, :data, :context, :created_at) do
        def self.from_api(data)
          new(id: Read.str(data, "id"), name: Read.str(data, "name"), summary: Read.opt(data, "summary"),
              session_id: Read.opt(data, "session_id"), data: Read.obj(data["data"]),
              context: Read.obj(data["context"]), created_at: Read.opt(data, "created_at"), raw: data)
        end
      end
    end
  end
end
