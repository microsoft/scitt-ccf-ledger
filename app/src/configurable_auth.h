// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#pragma once

#include "jwt_claims_schema.h"
#include "kv_types.h"
#include "tracing.h"

#include <ccf/common_auth_policies.h>
#include <ccf/rpc_context.h>

namespace scitt
{
  /**
   * Authentication policy that requires a JWT 'Authorization' header.
   *
   * The policy is only active if enabled by the service configuration.
   * In addition to being signed appropriately, tokens must contain the minimum
   * set of claims required by the configuration.
   */
  class ConfigurableJwtAuthnPolicy : public ccf::JwtAuthnPolicy
  {
  public:
    std::unique_ptr<ccf::AuthnIdentity> authenticate(
      ccf::kv::ReadOnlyTx& tx,
      const std::shared_ptr<ccf::RpcContext>& ctx,
      std::string& error_reason) override
    {
      auto identity = JwtAuthnPolicy::authenticate(tx, ctx, error_reason);
      if (!identity)
      {
        log_auth_error(ctx, error_reason);
        return nullptr;
      }

      const auto* jwt =
        dynamic_cast<const ccf::JwtAuthnIdentity*>(identity.get());
      if (!jwt)
      {
        throw std::logic_error("JwtAuthnPolicy returned a bad identity type.");
      }

      auto handle = tx.template ro<ConfigurationTable>(CONFIGURATION_TABLE);
      auto cfg = handle->get().value_or(Configuration{});
      const auto& jwt_config = cfg.authentication.jwt;
      if (!jwt_config.is_object())
      {
        error_reason = "JWT authentication is not enabled";
        log_auth_error(ctx, error_reason);
        return nullptr;
      }

      if (check_jwt_claims(jwt->payload, jwt_config, error_reason))
      {
        return identity;
      }
      else
      {
        log_auth_error(ctx, error_reason);
        return nullptr;
      }
    }

    static bool check_jwt_claims(
      const nlohmann::json& claims,
      const nlohmann::json& jwt_config,
      std::string& error_reason)
    {
      if (
        !jwt_config.is_object() || jwt_config.contains("anyOfClaims") ||
        jwt_config.contains("oneOfClaims"))
      {
        error_reason = "Unsupported JWT authentication configuration";
        return false;
      }

      if (jwt_config.contains("$schema"))
      {
        if (jwt_config.contains("requiredClaims"))
        {
          error_reason = "Cannot mix JWT claims schema and requiredClaims";
          return false;
        }
        static thread_local JwtClaimsSchema schema_validator;
        return schema_validator.validate(jwt_config, claims, error_reason);
      }

      if (
        jwt_config.contains("type") || jwt_config.contains("properties") ||
        jwt_config.contains("required") || jwt_config.contains("anyOf"))
      {
        error_reason = "JWT claims schema requires $schema";
        return false;
      }

      const auto required_claims =
        jwt_config.value("requiredClaims", nlohmann::json());
      if (!required_claims.is_object())
      {
        error_reason = "JWT authentication is not enabled";
        return false;
      }
      return check_claims(claims, required_claims, error_reason);
    }

    static bool check_claims(
      const nlohmann::json& claims,
      const nlohmann::json& required_claims,
      std::string& error_reason)
    {
      if (!claims.is_object())
      {
        // This is enforced by CCF's JWT parser already.
        throw std::logic_error("Ill-formed JWT claims");
      }

      for (auto& kv : required_claims.items())
      {
        auto it = claims.find(kv.key());
        if (it == claims.end() || *it != kv.value())
        {
          error_reason = fmt::format("Missing claim {}", kv.key());
          return false;
        }
      }
      return true;
    }

    static void log_auth_error(
      const std::shared_ptr<ccf::RpcContext>& ctx, std::string& error_reason)
    {
      if (const auto scope = get_request_scope(*ctx))
      {
        scope->error_code = ccf::errors::InvalidAuthenticationInfo;
      }

      // Retain the existing INFO audit record; the final END adds correlated
      // status and Code. Reason is last, so spaces stay readable.
      CCF_APP_INFO(
        "ClientRequestId={} Verb={} URL={} Status=401 "
        "Code=InvalidAuthenticationInfo Reason={}",
        escape_log_field(
          ctx->get_request_header(CLIENT_REQUEST_ID_HEADER).value_or(""),
          MAX_LOGGED_CLIENT_ID),
        ctx->get_request_verb().c_str(),
        escape_log_field(ctx->get_request_url(), MAX_LOGGED_URL),
        escape_log_field(error_reason, MAX_LOGGED_REASON, false));
    }
  };

  /**
   * An authentication policy that allows any request through, only if permitted
   * by the service configuration.
   *
   * This policy is always included in the compile time set of policies, but the
   * `authentication.allow_unauthenticated` boolean service configuration option
   * controls whether it is active. The option is false by default.
   *
   * When constructed with is_read_policy=true, the policy also checks
   * `allowUnauthenticatedReads`, enabling selected SCITT retrieval endpoints
   * to allow unauthenticated access while write endpoints require JWT.
   */
  class ConfigurableEmptyAuthnPolicy : public ccf::EmptyAuthnPolicy
  {
    bool is_read_policy_;

  public:
    explicit ConfigurableEmptyAuthnPolicy(bool is_read_policy = false) :
      is_read_policy_(is_read_policy)
    {}

    std::unique_ptr<ccf::AuthnIdentity> authenticate(
      ccf::kv::ReadOnlyTx& tx,
      const std::shared_ptr<ccf::RpcContext>& ctx,
      std::string& error_reason) override
    {
      auto handle = tx.template ro<ConfigurationTable>(CONFIGURATION_TABLE);
      auto cfg = handle->get().value_or(Configuration{});

      bool allow = cfg.authentication.allow_unauthenticated;
      if (!allow && is_read_policy_)
      {
        allow = cfg.authentication.get_allow_unauthenticated_reads();
      }

      if (allow)
      {
        return EmptyAuthnPolicy::authenticate(tx, ctx, error_reason);
      }
      else
      {
        return nullptr;
      }
    }
  };
}
