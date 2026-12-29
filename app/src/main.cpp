// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#include "call_types.h"
#include "configurable_auth.h"
#include "constants.h"
#include "cose.h"
#include "did/document.h"
#include "generated/constants.h"
#include "historical/historical_queries_adapter.h"
#include "http_error.h"
#include "kv_types.h"
#include "operations_endpoints.h"
#include "policy_engine.h"
#include "service_endpoints.h"
#include "tracing.h"
#include "util.h"
#include "verifier.h"

#include <ccf/app_interface.h>
#include <ccf/base_endpoint_registry.h>
#include <ccf/common_auth_policies.h>
#include <ccf/crypto/base64.h>
#include <ccf/crypto/cose.h>
#include <ccf/ds/logger.h>
#include <ccf/endpoint.h>
#include <ccf/historical_queries_adapter.h>
#include <ccf/historical_queries_interface.h>
#include <ccf/http_query.h>
#include <ccf/kv/value.h>
#include <ccf/node/quote.h>
#include <ccf/run.h>
#include <ccf/service/tables/cert_bundles.h>
#include <ccf/service/tables/members.h>
#include <ccf/service/tables/nodes.h>
#include <ccf/service/tables/service.h>
#include <iomanip>
#include <map>
#include <openssl/evp.h>
#include <regex>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string>
#include <tuple>
#include <unordered_map>
#include <utility>
#include <vector>

namespace scitt
{
  using ccf::endpoints::EndpointContext;

  /**
   * Obtain COSE receipt in the format described in
   * https://datatracker.ietf.org/doc/draft-ietf-cose-merkle-tree-proofs/
   * from a CCF TxReceiptImplPtr obtained through a historical query.
   * The proof format is described in
   * https://datatracker.ietf.org/doc/draft-birkholz-cose-receipts-ccf-profile/
   */
  std::vector<uint8_t> get_cose_receipt(
    const ccf::TxReceiptImplPtr& receipt_ptr)
  {
    auto proof = ccf::describe_merkle_proof_v1(*receipt_ptr);
    if (!proof.has_value())
    {
      throw InternalCborError("Failed to get Merkle proof");
    }

    auto signature = describe_cose_signature_v1(*receipt_ptr);
    if (!signature.has_value())
    {
      throw InternalCborError("Failed to get COSE signature");
    }

    // See
    // https://datatracker.ietf.org/doc/draft-ietf-cose-merkle-tree-proofs/
    // Page 11, vdp is the label for verifiable-proods in the unprotected
    // header of the receipt
    const int64_t vdp = 396;
    // -1 is the label for inclusion-proofs
    auto inclusion_proof = ccf::cose::edit::pos::AtKey{-1};
    ccf::cose::edit::desc::Value inclusion_desc{inclusion_proof, vdp, *proof};

    auto cose_receipt =
      ccf::cose::edit::set_unprotected_header(*signature, inclusion_desc);
    return cose_receipt;
  }

  class AppEndpoints : public ccf::UserEndpointRegistry
  {
  private:
    std::unique_ptr<verifier::Verifier> verifier = nullptr;
    static constexpr auto get_entry_receipt_path = "/entries/{txid}";
    ccf::endpoints::EndpointPtr resolve_receipt;

    /**
     * Create an endpoint with a default locally committed handler.
     */
    ccf::endpoints::Endpoint make_endpoint(
      const std::string& method,
      ccf::RESTVerb verb,
      const ccf::endpoints::EndpointFunction& f,
      const ccf::AuthnPolicies& ap) override
    {
      return make_endpoint_with_local_commit_handler(
        method, verb, f, ccf::endpoints::default_locally_committed_func, ap);
    }

    /**
     * Create an endpoint with a custom locally committed handler.
     * Although the additional handler is supplied it does not
     * guarantee that it will be called.
     */
    ccf::endpoints::Endpoint make_endpoint_with_local_commit_handler(
      const std::string& method,
      ccf::RESTVerb verb,
      const ccf::endpoints::EndpointFunction& f,
      const ccf::endpoints::LocallyCommittedEndpointFunction& l,
      const ccf::AuthnPolicies& ap)
    {
      const std::function<ccf::ApiResult(timespec & time)> get_time =
        [this](timespec& time) {
          return this->get_untrusted_host_time_v1(time);
        };

      auto endpoint =
        ccf::UserEndpointRegistry::make_endpoint(
          method,
          verb,
          tracing_adapter_first(error_adapter(f), method, get_time),
          ap)
          .set_locally_committed_function(
            tracing_adapter_last(l, method, get_time));
      return endpoint;
    }

  public:
    AppEndpoints(ccf::AbstractNodeContext& context_) :
      ccf::UserEndpointRegistry(context_)
    {
      const ccf::AuthnPolicies authn_policy = {
        std::make_shared<ConfigurableEmptyAuthnPolicy>(),
        std::make_shared<ConfigurableJwtAuthnPolicy>(),
      };

      // Selected SCITT retrieval endpoints use a read-aware policy that
      // respects allowUnauthenticatedReads.
      const ccf::AuthnPolicies read_authn_policy = {
        std::make_shared<ConfigurableEmptyAuthnPolicy>(true),
        std::make_shared<ConfigurableJwtAuthnPolicy>(),
      };

      SCITT_DEBUG("Get historical state from CCF");
      auto& state_cache = context.get_historical_state();
      state_cache.set_default_expiry_duration(HISTORICAL_CACHE_EXPIRY);

      verifier = std::make_unique<verifier::Verifier>();

      auto register_signed_statement = [this, &context_](EndpointContext& ctx) {
        const auto parsed_query =
          ccf::http::parse_query(ctx.rpc_ctx->get_request_query());
        const auto version = api_version(parsed_query);
        bool wait_for_commit = false;
        std::string error_reason;
        if (
          !ccf::http::get_query_value(
            parsed_query, "waitForCommit", wait_for_commit, error_reason) &&
          parsed_query.find("waitForCommit") != parsed_query.end())
        {
          if (version == ApiVersion::Rfc10103)
          {
            throw BadRequestCborError(
              errors::QueryParameterError, error_reason);
          }
          throw BadRequestJsonError(errors::QueryParameterError, error_reason);
        }

        if (version == ApiVersion::Rfc10103)
        {
          // Use the service's public authority, not the Host of a particular
          // node, for the receipt URL. Check it before accepting the write.
          auto issuer = service_issuer(context_);
          static const std::regex authority(
            R"(([A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(:[0-9]{1,5})?)");
          if (!std::regex_match(issuer, authority))
          {
            throw InternalCborError("Invalid receipt issuer authority");
          }
          get_app_data(ctx.rpc_ctx).receipt_issuer = std::move(issuer);
        }

        if (wait_for_commit)
        {
          ctx.rpc_ctx->set_consensus_committed_function(
            [&context_, version](ccf::endpoints::CommittedTxInfo& info) {
              auto host =
                info.rpc_ctx->get_request_header(ccf::http::headers::HOST);
              if (info.status == ccf::FinalTxStatus::Invalid)
              {
                info.rpc_ctx->set_response_status(
                  HTTP_STATUS_SERVICE_UNAVAILABLE);
                info.rpc_ctx->set_response_header(
                  ccf::http::headers::CONTENT_TYPE,
                  cbor::CBOR_ERROR_CONTENT_TYPE);
                info.rpc_ctx->set_response_body(cbor::cbor_error(
                  errors::InternalError,
                  "The submission could not be committed and was rolled "
                  "back, please retry"));
                return;
              }

              auto receipt =
                ccf::endpoints::build_receipt_for_committed_tx(context_, info);
              if (receipt == nullptr)
              {
                if (version == ApiVersion::Rfc10103)
                {
                  info.rpc_ctx->set_response_header(
                    ccf::http::headers::CONTENT_TYPE,
                    cbor::CBOR_ERROR_CONTENT_TYPE);
                  info.rpc_ctx->set_response_body(cbor::cbor_error(
                    errors::InternalError, "Failed to build receipt"));
                }
                return;
              }

              auto cose_receipt = get_cose_receipt(receipt);

              info.rpc_ctx->set_response_status(HTTP_STATUS_CREATED);
              info.rpc_ctx->set_response_header(
                ccf::http::headers::CONTENT_TYPE,
                version == ApiVersion::ScrapiV09 ?
                  CT_SCITT_RECEIPT :
                  ccf::http::headervalues::contenttype::COSE);
              info.rpc_ctx->set_response_header(
                ccf::http::headers::CCF_TX_ID, info.tx_id.to_str());
              if (version != ApiVersion::Rfc10103 && host.has_value())
              {
                info.rpc_ctx->set_response_header(
                  ccf::http::headers::LOCATION,
                  fmt::format(
                    "https://{}/entries/{}",
                    host.value(),
                    info.tx_id.to_str()));
              }
              info.rpc_ctx->set_response_body(cose_receipt);
            });
        }

        const auto& body = ctx.rpc_ctx->get_request_body();
        auto cfg = ctx.tx.template ro<ConfigurationTable>(CONFIGURATION_TABLE)
                     ->get()
                     .value_or(Configuration{});

        const auto max_entry_size =
          cfg.max_signed_statement_bytes.value_or(MAX_ENTRY_SIZE_BYTES_DEFAULT);
        SCITT_TRACE(
          "Signed statement size={} bytes, maximum allowed size={} bytes",
          body.size(),
          max_entry_size);

        if (body.size() > max_entry_size)
        {
          throw BadRequestCborError(
            errors::PayloadTooLarge,
            fmt::format(
              "Entry size {} exceeds maximum allowed size {}",
              body.size(),
              max_entry_size));
        }

        ::timespec host_time;
        auto result = this->get_untrusted_host_time_v1(host_time);
        if (result != ccf::ApiResult::OK)
        {
          throw InternalCborError(fmt::format(
            "Failed to get host time: {}", ccf::api_result_to_str(result)));
        }

        cose::ProtectedHeader phdr;
        cose::UnprotectedHeader uhdr;
        std::span<uint8_t> payload;
        std::optional<verifier::VerifiedSevSnpAttestationDetails> details;
        try
        {
          SCITT_TRACE("Verify submitted signed statement");
          std::tie(phdr, uhdr, payload, details) =
            verifier->verify_signed_statement(body, host_time, cfg);
        }
        catch (const verifier::VerificationError& e)
        {
          throw BadRequestCborError(errors::InvalidInput, e.what());
        }

        // Use Rego policy if defined, otherwise use JS policy if defined
        // If neither is defined, do not apply any policy, but reject if
        // CWT issuer is present.
        if (cfg.policy.policy_rego.has_value())
        {
          SCITT_TRACE("Using Rego Policy");
          auto start = std::chrono::steady_clock::now();
          const auto policy_violation_reason = check_for_policy_violations_rego(
            cfg.policy.policy_rego.value(),
            "configured_policy",
            phdr,
            uhdr,
            payload,
            details,
            cfg.policy.get_policy_rego_statement_limit());
          if (policy_violation_reason.has_value())
          {
            throw BadRequestCborError(
              errors::PolicyFailed,
              fmt::format(
                "Policy was not met: {}", policy_violation_reason.value()));
          }
          auto end = std::chrono::steady_clock::now();
          auto elapsed =
            std::chrono::duration_cast<std::chrono::microseconds>(end - start);
          SCITT_TRACE("Rego Policy check passed in {}us", elapsed.count());
        }
        else if (cfg.policy.policy_script.has_value())
        {
          SCITT_TRACE("Using JS Policy");
          auto start = std::chrono::steady_clock::now();
          const auto policy_violation_reason = check_for_policy_violations(
            cfg.policy.policy_script.value(),
            "configured_policy",
            phdr,
            uhdr,
            payload,
            details);
          if (policy_violation_reason.has_value())
          {
            throw BadRequestCborError(
              errors::PolicyFailed,
              fmt::format(
                "Policy was not met: {}", policy_violation_reason.value()));
          }
          auto end = std::chrono::steady_clock::now();
          auto elapsed =
            std::chrono::duration_cast<std::chrono::microseconds>(end - start);
          SCITT_TRACE("JS Policy check passed in {}us", elapsed.count());
        }
        else
        {
          if (verifier::contains_cwt_issuer(phdr))
          {
            throw BadRequestCborError(
              errors::PolicyFailed,
              "Policy was not met: CWT issuer present but no policy "
              "configured");
          }
          else
          {
            SCITT_TRACE("No policy applied");
          }
        }

        // Remove un-authenticated content from payload, and only keep the
        // actual signed statement, i.e. the bytes that are in fact signed.
        const auto signed_statement = ccf::cose::edit::set_unprotected_header(
          body, ccf::cose::edit::desc::Empty{});

        // Bind the digest of the signed statement in the Merkle Tree as a
        // claims digest for this transaction
        ctx.rpc_ctx->set_claims_digest(
          ccf::ClaimsDigest::Digest(signed_statement));

        // Store the original COSE_Sign1 message in the KV, so we can retrieve
        // it later, inject the receipt in it, and serve a transparent
        // statement.
        auto* entry_table = ctx.tx.template rw<EntryTable>(ENTRY_TABLE);
        entry_table->put(signed_statement);
        SCITT_TRACE("Signed statement stored in the ledger");
      };

      /**
       * Signed Statement Registration, 2.1.2 in
       * https://datatracker.ietf.org/doc/draft-ietf-scitt-scrapi/
       */
      make_endpoint_with_local_commit_handler(
        "/entries",
        HTTP_POST,
        register_signed_statement,
        operation_locally_committed_func,
        authn_policy)
        .add_query_parameter<bool>(
          "waitForCommit",
          ccf::endpoints::QueryParamPresence::OptionalParameter)
        .set_forwarding_required(ccf::endpoints::ForwardingRequired::Always)
        .set_redirection_strategy(
          ccf::endpoints::RedirectionStrategy::ToPrimary)
        .install();

      auto is_tx_committed =
        [this](ccf::View view, ccf::SeqNo seqno, std::string& error_reason) {
          return ccf::historical::is_tx_committed_v2(
            consensus, view, seqno, error_reason);
        };

      auto get_entry_receipt =
        [](
          EndpointContext& ctx,
          const ccf::historical::StatePtr& historical_state) {
          SCITT_TRACE("Get transaction historical state");
          auto historical_tx = historical_state->store->create_read_only_tx();

          auto* entries = historical_tx.template ro<EntryTable>(ENTRY_TABLE);
          auto entry = entries->get();
          const auto version = api_version(*ctx.rpc_ctx);
          if (!entry.has_value())
          {
            if (version == ApiVersion::Rfc10103)
            {
              throw NotFoundCborError(
                "Not Found", "The transaction is not a registration.");
            }
            throw BadRequestCborError(
              errors::InvalidInput,
              fmt::format(
                "Transaction ID {} does not correspond to a submission.",
                historical_state->transaction_id.to_str()));
          }

          SCITT_TRACE("Get receipt from the ledger");
          auto cose_receipt = get_cose_receipt(historical_state->receipt);

          ctx.rpc_ctx->set_response_body(cose_receipt);
          ctx.rpc_ctx->set_response_header(
            ccf::http::headers::CONTENT_TYPE,
            version == ApiVersion::ScrapiV09 ?
              CT_SCITT_RECEIPT :
              ccf::http::headervalues::contenttype::COSE);
        };

      // Only RFC 10103 needs an authoritative distinction between an
      // unknown entry and one still being registered.
      resolve_receipt = std::make_shared<ccf::endpoints::Endpoint>(
        make_endpoint(
          get_entry_receipt_path,
          HTTP_GET,
          historical::resolve_receipt(get_entry_receipt, state_cache, *this),
          read_authn_policy)
          .set_redirection_strategy(
            ccf::endpoints::RedirectionStrategy::ToPrimary));

      make_endpoint(
        get_entry_receipt_path,
        HTTP_GET,
        scitt::historical::entry_adapter_with_polling(
          get_entry_receipt, state_cache, is_tx_committed),
        read_authn_policy)
        .set_forwarding_required(ccf::endpoints::ForwardingRequired::Never)
        .set_redirection_strategy(ccf::endpoints::RedirectionStrategy::None)
        .install();

      static constexpr auto get_entry_statement_path =
        "/entries/{txid}/statement";
      auto get_entry_statement =
        [](
          EndpointContext& ctx,
          const ccf::historical::StatePtr& historical_state) {
          SCITT_TRACE("Get transaction historical state");
          auto historical_tx = historical_state->store->create_read_only_tx();

          auto* entries = historical_tx.template ro<EntryTable>(ENTRY_TABLE);
          auto entry = entries->get();
          if (!entry.has_value())
          {
            throw BadRequestCborError(
              errors::InvalidInput,
              fmt::format(
                "Transaction ID {} does not correspond to a submission.",
                historical_state->transaction_id.to_str()));
          }

          SCITT_TRACE("Get receipt from the ledger");
          auto cose_receipt = get_cose_receipt(historical_state->receipt);

          // See https://datatracker.ietf.org/doc/draft-ietf-scitt-architecture/
          // Section 4.4, 394 is the label for an array of receipts in the
          // unprotected header (scitt::cose::COSE_HEADER_PARAM_SCITT_RECEIPTS
          // here)
          const int64_t receipts =
            scitt::cose::COSE_HEADER_PARAM_SCITT_RECEIPTS;
          ccf::cose::edit::desc::Value receipts_desc{
            ccf::cose::edit::pos::InArray{}, receipts, cose_receipt};

          SCITT_TRACE("Embed receipt into transparent statement");
          auto statement =
            ccf::cose::edit::set_unprotected_header(*entry, receipts_desc);

          ctx.rpc_ctx->set_response_body(statement);
          ctx.rpc_ctx->set_response_header(
            ccf::http::headers::CONTENT_TYPE,
            api_version(*ctx.rpc_ctx) != ApiVersion::Legacy ?
              CT_SCITT_STATEMENT :
              ccf::http::headervalues::contenttype::COSE);
        };

      /**
       * This endpoint is not part of RFC,
       * but to avoid clients embedding the receipt in the statement
       * we provide a convenience endpoint that does this for them.
       */
      make_endpoint(
        get_entry_statement_path,
        HTTP_GET,
        scitt::historical::entry_adapter(
          get_entry_statement, state_cache, is_tx_committed),
        read_authn_policy)
        .set_forwarding_required(ccf::endpoints::ForwardingRequired::Never)
        .set_redirection_strategy(ccf::endpoints::RedirectionStrategy::None)
        .install();

      register_service_endpoints(context, *this);

      register_operations_endpoints(*this, read_authn_policy);
    }

    ccf::endpoints::EndpointDefinitionPtr find_endpoint(
      ccf::kv::Tx& tx, ccf::RpcContext& rpc_ctx) override
    {
      auto endpoint = ccf::UserEndpointRegistry::find_endpoint(tx, rpc_ctx);
      if (
        endpoint && endpoint->dispatch.uri_path == get_entry_receipt_path &&
        endpoint->dispatch.verb == HTTP_GET &&
        api_version(rpc_ctx) == ApiVersion::Rfc10103)
      {
        return resolve_receipt;
      }
      return endpoint;
    }

    /**
     * Skip the endpoints that CCF installs on every application (/api,
     * /commit, /tx, /receipt and /receipt/cose). SCITT serves entries and
     * receipts through its own endpoints, and /node/commit and /node/tx
     * report the commit state.
     */
    void init_handlers() override
    {
      // NOLINTNEXTLINE(bugprone-parent-virtual-call)
      ccf::BaseEndpointRegistry::init_handlers();
    }
  };
} // namespace scitt

namespace ccf
{
  std::unique_ptr<ccf::endpoints::EndpointRegistry> make_user_endpoints(
    ccf::AbstractNodeContext& context)
  {
    return std::make_unique<scitt::AppEndpoints>(context);
  }
} // namespace ccf

// Main entrypoint
int main(int argc, char** argv)
{
  return ccf::run(argc, argv);
}
