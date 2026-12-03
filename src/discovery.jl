const DEFAULT_TIMEOUT = (readtimeout = 20, connecttimeout = 10)

function ensure_https_fields(metadata::AuthorizationServerMetadata)
    for (field, value) in (
        ("authorization_endpoint", metadata.authorization_endpoint),
        ("token_endpoint", metadata.token_endpoint),
        ("device_authorization_endpoint", metadata.device_authorization_endpoint),
        ("jwks_uri", metadata.jwks_uri),
        ("introspection_endpoint", metadata.introspection_endpoint),
        ("revocation_endpoint", metadata.revocation_endpoint),
        ("pushed_authorization_request_endpoint", metadata.pushed_authorization_request_endpoint),
        ("backchannel_authentication_endpoint", metadata.backchannel_authentication_endpoint),
        ("end_session_endpoint", metadata.end_session_endpoint),
        ("registration_endpoint", metadata.registration_endpoint),
    )
        value === nothing && continue
        ensure_https_url(String(value), field)
    end
    for (alias, endpoint) in metadata.mtls_endpoint_aliases
        ensure_https_url(String(endpoint), "mtls_endpoint_aliases.$alias")
    end
end

"""
    fetch_protected_resource_metadata(url; headers=HTTP.Headers(), http=HTTP, verbose=false, kwargs...)

Downloads the OAuth 2.0 Protected Resource Metadata document defined by
RFC 8414/8707 and converts it into a convenient
[`ProtectedResourceMetadata`](@ref) struct.  The helper enforces HTTPS,
handles non-200 responses, and raises `OAuthError` with helpful messages
when JSON parsing fails.

# Examples
```julia
julia> metadata = fetch_protected_resource_metadata(
           \"https://payments.example/.well-known/oauth-protected-resource\";
           verbose = true,
       )
ProtectedResourceMetadata(…)
```
"""
function fetch_protected_resource_metadata(url::AbstractString; headers=HTTP.Headers(), http=HTTP, verbose::Bool=false, kwargs...)
    ensure_https_url(url, "Protected resource metadata URL")
    resp = http_request(http, "GET", url; headers=headers, verbose=verbose, DEFAULT_TIMEOUT..., kwargs...)
    status = resp.status
    status in 200:299 || throw(OAuthError(:http_error, "Failed to fetch protected resource metadata (status=$status)"))
    json = JSON.parse(String(resp.body))
    json isa AbstractDict || throw(OAuthError(:json_error, "Expected JSON object"))
    return ProtectedResourceMetadata(json)
end

# The metadata URLs to try for an issuer, in order. RFC 8414 Section 3.1 inserts
# the well-known segment between the host and the issuer's path; OpenID Connect
# Discovery appends it to the issuer. An issuer without a path has one URL per
# document name. An issuer with a path gets both placements.
function authorization_server_metadata_urls(issuer_url::String, issuer_uri)
    appended = [
        string(issuer_url, "/.well-known/oauth-authorization-server"),
        string(issuer_url, "/.well-known/openid-configuration"),
    ]
    path = strip_trailing_slash(String(issuer_uri.path))
    isempty(path) && return appended
    isempty(String(issuer_uri.query)) || return appended
    endswith(issuer_url, path) || return appended
    origin = issuer_url[1:prevind(issuer_url, lastindex(issuer_url) - ncodeunits(path) + 1)]
    return [
        string(origin, "/.well-known/oauth-authorization-server", path),
        appended[1],
        string(origin, "/.well-known/openid-configuration", path),
        appended[2],
    ]
end

"""
    fetch_authorization_server_metadata(issuer; headers=HTTP.Headers(), http=HTTP, verbose=false, kwargs...)

Reads the `.well-known/oauth-authorization-server` or
`.well-known/openid-configuration` document for the given `issuer` URL and
returns an [`AuthorizationServerMetadata`](@ref) value.  The function
double-checks the issuer identifier inside the document and verifies that
the endpoints are HTTPS.

For an issuer with a path, such as `https://id.example/tenant1`, it tries in
order: `https://id.example/.well-known/oauth-authorization-server/tenant1`
(RFC 8414), `https://id.example/tenant1/.well-known/oauth-authorization-server`,
`https://id.example/.well-known/openid-configuration/tenant1`, and
`https://id.example/tenant1/.well-known/openid-configuration` (OpenID Connect
Discovery). The first URL that answers with a metadata document is used.

# Examples
```julia
julia> auth = fetch_authorization_server_metadata(\"https://id.example\")
AuthorizationServerMetadata(issuer = \"https://id.example\", …)
```
"""
function fetch_authorization_server_metadata(issuer::AbstractString; headers=HTTP.Headers(), http=HTTP, verbose::Bool=false, kwargs...)
    issuer_url = strip_trailing_slash(String(issuer))
    issuer_uri = ensure_https_url(issuer_url, "Issuer URL")
    endpoints = authorization_server_metadata_urls(issuer_url, issuer_uri)
    last_err = nothing
    for endpoint in endpoints
        try
            resp = http_request(http, "GET", endpoint; headers=headers, verbose=verbose, DEFAULT_TIMEOUT..., kwargs...)
            status = resp.status
            status in 200:299 || throw(OAuthError(:http_error, "metadata request failed (status=$status)"))
            json = JSON.parse(String(resp.body))
            json isa AbstractDict || throw(OAuthError(:json_error, "Expected JSON object"))
            metadata = AuthorizationServerMetadata(json)
            metadata.issuer === nothing && throw(OAuthError(:metadata_error, "Issuer metadata is missing the issuer field"))
            expected_issuer = strip_trailing_slash(String(metadata.issuer))
            expected_issuer == issuer_url || throw(OAuthError(:metadata_error, "Issuer mismatch: expected $(issuer_url), got $(expected_issuer)"))
            ensure_https_fields(metadata)
            return metadata
        catch err
            if err isa OAuthError && (err.code in (:metadata_error, :invalid_uri, :insecure_endpoint))
                throw(err)
            end
            last_err = err
        end
    end
    if last_err isa OAuthError
        throw(last_err)
    end
    throw(OAuthError(:metadata_error, "Unable to fetch authorization server metadata for issuer $issuer_url"))
end

"""
    discover_oauth_metadata(prm_url; issuer=nothing, headers=HTTP.Headers(), http=HTTP, verbose=false)

One-stop helper that first grabs the protected resource metadata at
`prm_url`, then follows the resource’s declared authorization servers (or a
specific `issuer` you supply) to fetch issuer metadata.  Returns an
[`OAuthDiscoveryContext`](@ref) with everything you need to kick off a
client flow.

# Examples
```julia
julia> discovery = discover_oauth_metadata(\"https://api.example/.well-known/oauth-resource\")
OAuthDiscoveryContext(authorization_server = AuthorizationServerMetadata(...), …)
```
"""
function discover_oauth_metadata(prm_url::AbstractString; issuer::Union{Nothing,AbstractString}=nothing, headers=HTTP.Headers(), http=HTTP, verbose::Bool=false, kwargs...)
    resource_meta = fetch_protected_resource_metadata(prm_url; headers=headers, http=http, verbose=verbose, kwargs...)
    issuer_url = select_authorization_server(resource_meta; issuer=issuer)
    auth_meta = fetch_authorization_server_metadata(issuer_url; headers=headers, http=http, verbose=verbose, kwargs...)
    return OAuthDiscoveryContext(auth_meta, resource_meta)
end

"""
    discover_oauth_metadata_from_issuer(issuer_url; headers=HTTP.Headers(), http=HTTP, verbose=false)

Fetches the metadata for a standalone authorization server when you do not
have a protected resource document.  Returns an [`OAuthDiscoveryContext`](@ref)
with a `resource = nothing` placeholder, which still plugs directly into
the higher-level PKCE helpers.
"""
function discover_oauth_metadata_from_issuer(issuer_url::AbstractString; headers=HTTP.Headers(), http=HTTP, verbose::Bool=false, kwargs...)
    auth_meta = fetch_authorization_server_metadata(issuer_url; headers=headers, http=http, verbose=verbose, kwargs...)
    return OAuthDiscoveryContext(auth_meta, nothing)
end

"""
    select_authorization_server(resource_metadata; issuer=nothing) -> String

Chooses which authorization server to talk to for a given protected
resource.  When `issuer` is `nothing`, the first advertised entry wins.
When you pass an explicit issuer URL, the helper validates that the URL was
advertised by the resource metadata and raises an `OAuthError` otherwise.

# Examples
```julia
julia> select_authorization_server(resource_metadata)
\"https://idp.example\"

julia> select_authorization_server(resource_metadata; issuer = \"https://idp2.example\")
ERROR: OAuthError(metadata_error): Issuer https://idp2.example not found in resource metadata
```
"""
function select_authorization_server(metadata::ProtectedResourceMetadata; issuer::Union{Nothing,AbstractString}=nothing)
    isempty(metadata.authorization_servers) && throw(OAuthError(:metadata_error, "No authorization servers declared by resource"))
    if issuer !== nothing
        for candidate in metadata.authorization_servers
            candidate == issuer && return candidate
        end
        throw(OAuthError(:metadata_error, "Issuer $(issuer) not found in resource metadata"))
    end
    return first(metadata.authorization_servers)
end
