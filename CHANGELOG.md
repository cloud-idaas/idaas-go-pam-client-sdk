# Changelog

## Unreleased

### Fixed

- Resolve the default PAM provider on the first authenticated call. Anonymous operations can run while PAM-scope credentials are unavailable.
- Keep remote diagnostics out of formatted errors and automatic server-error logs. HTTP, provider, and response errors now wrap Core errors. Migrate direct type assertions such as `err.(coreerrors.IDaaSError)` to `errors.As(err, &target)`.
- Preserve nested HTTP errors and their status, error code, and request ID on Core 5xx failures. Nested OAuth errors also retain their own request ID when supplied.
- Preserve Core cache, concurrency, and unexpected error types, including `errors.Is` checks for refresh backoff and `ErrStaleCredentialReturned` underlying cause retention. Handle typed-nil errors from injected dependencies.
- Report missing or malformed credential content in an API key response as `InvalidCredentialResponse`.

- Reject plaintext Developer API endpoints, control characters, and `:0` ports before credential lookup, and accept OAuth client responses with the API key field omitted.
- Include PAM's repository name and own module version in User-Agent on default and injected HTTP paths; honor hostname, application and deployment metadata, validating explicit values before credentials or HTTP.
- Reuse Core transport protections instead of maintaining a separate HTTP implementation. Preserve PAM's whole-request deadline and timeout classification, credential isolation, response limits, TLS verification and redirect security regressions.
- Pass `HTTPConfiguration` through `corehttp.NewDefaultHttpClientWithProxy` for SDK-owned clients and inherit frozen `factory.GetProxyConfig()` proxy settings on Core-backed clients (`useHttpsProxy`/`httpsProxy`, `IDAAS_USE_HTTPS_PROXY`, and `HTTPS_PROXY`).

### Dependency upgrade

- Upgrade the Core SDK dependency to `v0.1.1-beta.0`.

### Added

Initial release:

- API Key retrieval; JWT generation and retrieval; token listing, validation,
  revocation and reinstatement; cloud role STS queries for Alibaba Cloud, AWS
  and Tencent Cloud.
- Explicit configuration, Core factory defaults and a fluent builder, with
  injectable credential providers, HTTP clients and loggers.
- Context-aware requests, concurrent client calls and explicit resource ownership.
- Optional request values, typed responses, Core error types and Request IDs.
- Go 1.18 source compatibility and runnable usage examples.
