const JSONObject = JSON.Object{String,Any}

"""
    RefreshTokenStore

Abstract interface for persisting refresh tokens between OAuth sessions.
Concrete stores implement three simple methods—`load_refresh_token`,
`save_refresh_token!`, and `clear_refresh_token!`—so that the higher-level
PKCE helpers can securely remember long-lived refresh tokens without you
writing boilerplate.

With the built-in stores, concurrent `refresh_pkce_token` calls that
use the stored token redeem it once; custom stores get no such coordination.
"""
abstract type RefreshTokenStore end

"""
    RefreshFlight()

Per-store state that lets concurrent refreshes redeem the stored refresh token once.
One refresh runs at a time; a caller that waited while a refresh with the same
request finished gets that refresh's token or error instead of redeeming again.
"""
mutable struct RefreshFlight
    const lock::ReentrantLock
    @atomic finished::Int
    request::String   # endpoint, form fields (without the refresh token), and DPoP key of the last finished refresh
    outcome::Any      # its TokenResponse, or the exception it threw
    failed::Bool
end

RefreshFlight() = RefreshFlight(ReentrantLock(), 0, "", nothing, false)
# the outcome holds live tokens, so printing a store must not show it
Base.show(io::IO, ::RefreshFlight) = print(io, "OAuth.RefreshFlight()")

"""
    InMemoryRefreshTokenStore()

Minimal refresh token holder that keeps the token only in process memory.
Great for short-lived CLI tools or testing, but tokens are lost when your
process exits.

# Examples
```julia
julia> store = InMemoryRefreshTokenStore();
julia> save_refresh_token!(store, cfg, \"REFRESH123\")
julia> load_refresh_token(store, cfg)
\"REFRESH123\"
```
"""
struct InMemoryRefreshTokenStore <: RefreshTokenStore
    token::Base.RefValue{Union{Nothing,String}}
    flight::RefreshFlight
end

Base.show(io::IO, x::InMemoryRefreshTokenStore) = show_redacted(io, x, (:flight,))

InMemoryRefreshTokenStore(token) = InMemoryRefreshTokenStore(token, RefreshFlight())
InMemoryRefreshTokenStore() = InMemoryRefreshTokenStore(Base.RefValue{Union{Nothing,String}}(nothing))

"""
    FileBasedRefreshTokenStore(path; permissions=0o600, lock_path=nothing, stale_age=30)

Persists refresh tokens on disk with optional POSIX permissions and a PID
lockfile to guard against concurrent writes.  Use this from desktop apps
that need to stay logged in between runs.
"""
struct FileBasedRefreshTokenStore <: RefreshTokenStore
    path::String
    permissions::Union{Nothing,UInt}
    lock_path::String
    lock_stale_age::Float64
    flight::RefreshFlight
end

FileBasedRefreshTokenStore(path, permissions, lock_path, lock_stale_age) =
    FileBasedRefreshTokenStore(path, permissions, lock_path, lock_stale_age, RefreshFlight())

const DEFAULT_REFRESH_TOKEN_LOCK_STALE_AGE = 30.0

"""
    FileBasedRefreshTokenStore(path; permissions=0o600, lock_path="\$path.lock", stale_age=30)

Helper constructor that normalizes user paths, lock file locations, and
permission bits for `FileBasedRefreshTokenStore`.  The defaults mirror the
security recommendations from the OAuth 2.0 Security BCP—only the current
user can read the file, and PID lock files expire after 30 seconds to avoid
wedging the store if a process crashes.
"""
function FileBasedRefreshTokenStore(path::AbstractString; permissions::Union{Integer,Nothing}=0o600, lock_path::Union{AbstractString,Nothing}=nothing, stale_age::Real=DEFAULT_REFRESH_TOKEN_LOCK_STALE_AGE)
    perm_value = permissions === nothing ? nothing : UInt(permissions)
    resolved_path = expanduser(String(path))
    resolved_lock = lock_path === nothing ? string(resolved_path, ".lock") : expanduser(String(lock_path))
    stale = stale_age <= 0 ? 0.0 : Float64(stale_age)
    return FileBasedRefreshTokenStore(resolved_path, perm_value, resolved_lock, stale)
end

const TOKEN_FILE_VERSION = 2
const TOKEN_FILE_ENCODING = "base64"

function refresh_token_file_contents(token::String)
    payload = Dict(
        "version" => TOKEN_FILE_VERSION,
        "encoding" => TOKEN_FILE_ENCODING,
        "refresh_token" => base64standard(token),
    )
    return JSON.json(payload) * "\n"
end


refresh_token_dir(path::AbstractString) = begin
    dir = dirname(path)
    return isempty(dir) ? "." : dir
end

function ensure_refresh_token_dir(path::AbstractString)
    dir = refresh_token_dir(path)
    if dir != "." && !isdir(dir)
        mkpath(dir)
    end
end

function apply_refresh_token_permissions(path::AbstractString, permissions::Union{Nothing,UInt}, verbose::Bool)
    permissions === nothing && return
    try
        chmod(path, Int(permissions))
    catch err
        verbose && @warn "Unable to set permissions on refresh token file" path=path err=err
    end
end

function decode_token_field(value, encoding::String)
    value isa AbstractString || return nothing
    if encoding == TOKEN_FILE_ENCODING
        decoded = try
            base64urldecode(String(value))
        catch
            nothing
        end
        return decoded === nothing ? nothing : String(decoded)
    elseif encoding == "plain"
        return String(value)
    end
    return nothing
end

function decode_token_document(raw::String)
    stripped = strip(raw)
    isempty(stripped) && return nothing
    parsed = try
        JSON.parse(stripped)
    catch _
        nothing
    end
    if parsed isa AbstractDict
        version_value = get(() -> TOKEN_FILE_VERSION, parsed, "version")
        version = if version_value isa Integer
            version_value
        elseif version_value isa AbstractString
            tryparse(Int, String(version_value))
        elseif version_value isa Real
            Int(floor(version_value))
        else
            nothing
        end
        version === nothing && return nothing
        version == TOKEN_FILE_VERSION || return nothing
        encoding_value = get(() -> TOKEN_FILE_ENCODING, parsed, "encoding")
        encoding = encoding_value isa AbstractString ? String(encoding_value) : TOKEN_FILE_ENCODING
        access_token = decode_token_field(get(() -> nothing, parsed, "access_token"), encoding)
        refresh_token = decode_token_field(get(() -> nothing, parsed, "refresh_token"), encoding)
        refresh_token === nothing && (refresh_token = decode_token_field(get(() -> nothing, parsed, "token"), encoding))
        expires_at_value = get(() -> nothing, parsed, "expires_at")
        expires_at = expires_at_value === nothing ? nothing : try_parse_time(expires_at_value)
        token_type = get(() -> nothing, parsed, "token_type")
        token_type = token_type isa AbstractString ? String(token_type) : nothing
        scope = get(() -> nothing, parsed, "scope")
        scope = scope isa AbstractString ? String(scope) : nothing
        return (
            access_token = access_token,
            refresh_token = refresh_token,
            expires_at = expires_at,
            token_type = token_type,
            scope = scope,
        )
    end
    return (
        access_token = nothing,
        refresh_token = stripped,
        expires_at = nothing,
        token_type = nothing,
        scope = nothing,
    )
end

function with_refresh_token_lock(f::Function, store::FileBasedRefreshTokenStore, verbose::Bool)
    ensure_refresh_token_dir(store.lock_path)
    try
        return mkpidlock(store.lock_path; stale_age=store.lock_stale_age) do
            f()
        end
    catch err
        verbose && @warn "Failed to acquire refresh token file lock" path=store.lock_path err=err
        rethrow(err)
    end
end

"""
    CallbackRefreshTokenStore(; load, save, clear=nothing)

Adapter that lets you plug arbitrary storage backends (a password manager,
Keychain, cloud secret store, etc.) into the refresh-token lifecycle using
plain Julia callables.  Provide lambdas for `load`, `save`, and optionally
`clear`; the PKCE helpers will call them at the right moments.
"""
struct CallbackRefreshTokenStore{L,S,C} <: RefreshTokenStore
    load_callback::L
    save_callback::S
    clear_callback::C
    flight::RefreshFlight
end

# the callbacks are closures, and closures print the values they capture (often the token)
Base.show(io::IO, x::CallbackRefreshTokenStore) = show_redacted(io, x, (:flight,))

CallbackRefreshTokenStore(load::L, save::S, clear::C) where {L,S,C} =
    CallbackRefreshTokenStore{L,S,C}(load, save, clear, RefreshFlight())

"""
    CallbackRefreshTokenStore(; load, save, clear=nothing)

Builds a `CallbackRefreshTokenStore` from the supplied callables.  Each
callable receives the `PublicClientConfig` so you can key off client IDs or
redirect URIs when persisting secrets.
"""
function CallbackRefreshTokenStore(; load, save, clear=nothing)
    clear_fn = clear === nothing ? (_config) -> nothing : clear
    return CallbackRefreshTokenStore(load, save, clear_fn)
end

"""
    WWWAuthenticateChallenge

Small utility struct produced by [`parse_www_authenticate`](@ref).  It
captures the challenge `scheme` (e.g. `\"Bearer\"`, `\"DPoP\"`), an
optional bare `token`, and parsed key/value parameters.
"""
Base.@kwdef struct WWWAuthenticateChallenge
    scheme::String
    token::Union{String,Nothing}
    params::Dict{String,String}
end

WWWAuthenticateChallenge(scheme::AbstractString; token=nothing, params=Dict{String,String}()) =
    WWWAuthenticateChallenge(String(scheme), token === nothing ? nothing : String(token), Dict{String,String}(params))

realm(ch::WWWAuthenticateChallenge) = get(ch.params, "realm", nothing)

"""
    ProtectedResourceMetadata

Structured view over the JSON document described in RFC 8414 §4.  Use it to
determine which authorization servers protect a resource, the default
scopes, and documentation URLs.
"""
Base.@kwdef struct ProtectedResourceMetadata
    resource::Union{String,Nothing}
    authorization_servers::Vector{String}
    scopes_supported::Vector{String}
    resource_documentation::Union{String,Nothing}
    resource_registration_endpoint::Union{String,Nothing}
    raw::JSONObject
end

function ProtectedResourceMetadata(data::JSONObject)
    authz = String[]
    if haskey(data, "authorization_servers")
        for item in data["authorization_servers"]
            item isa AbstractString && push!(authz, String(item))
        end
    end
    scopes = String[]
    if haskey(data, "scopes_supported")
        for item in data["scopes_supported"]
            item isa AbstractString && push!(scopes, String(item))
        end
    end
    documentation = get(data, "resource_documentation", nothing)
    registration_endpoint = get(data, "resource_registration_endpoint", nothing)
    return ProtectedResourceMetadata(
        resource = haskey(data, "resource") ? String(data["resource"]) : nothing,
        authorization_servers = authz,
        scopes_supported = scopes,
        resource_documentation = maybe_string(documentation),
        resource_registration_endpoint = maybe_string(registration_endpoint),
        raw = data,
    )
end

"""
    AuthorizationServerMetadata

Container for the giant OpenID Connect Discovery document plus OAuth
extensions (PAR, CIBA, etc.).  The fields mirror common metadata names so
completions in the REPL are easy to discover.
"""
Base.@kwdef struct AuthorizationServerMetadata
    issuer::Union{String,Nothing}
    authorization_endpoint::Union{String,Nothing}
    token_endpoint::Union{String,Nothing}
    device_authorization_endpoint::Union{String,Nothing}
    jwks_uri::Union{String,Nothing}
    scopes_supported::Vector{String}
    response_types_supported::Vector{String}
    grant_types_supported::Vector{String}
    code_challenge_methods_supported::Vector{String}
    token_endpoint_auth_methods_supported::Vector{String}
    token_endpoint_auth_signing_alg_values_supported::Vector{String}
    introspection_endpoint::Union{String,Nothing}
    revocation_endpoint::Union{String,Nothing}
    pushed_authorization_request_endpoint::Union{String,Nothing}
    backchannel_authentication_endpoint::Union{String,Nothing}
    end_session_endpoint::Union{String,Nothing}
    registration_endpoint::Union{String,Nothing}
    mtls_endpoint_aliases::Dict{String,String}
    authorization_response_iss_parameter_supported::Bool
    request_object_signing_alg_values_supported::Vector{String}
    request_parameter_supported::Bool
    request_uri_parameter_supported::Bool
    require_pushed_authorization_requests::Bool
    raw::JSONObject
end

function AuthorizationServerMetadata(data::JSONObject)
    return AuthorizationServerMetadata(
        issuer = get(data, "issuer", nothing) |> maybe_string,
        authorization_endpoint = get(data, "authorization_endpoint", nothing) |> maybe_string,
        token_endpoint = get(data, "token_endpoint", nothing) |> maybe_string,
        device_authorization_endpoint = get(data, "device_authorization_endpoint", nothing) |> maybe_string,
        jwks_uri = get(data, "jwks_uri", nothing) |> maybe_string,
        scopes_supported = collect_strings(get(data, "scopes_supported", Any[])),
        response_types_supported = collect_strings(get(data, "response_types_supported", Any[])),
        grant_types_supported = collect_strings(get(data, "grant_types_supported", Any[])),
        code_challenge_methods_supported = collect_strings(get(data, "code_challenge_methods_supported", Any[])),
        token_endpoint_auth_methods_supported = collect_strings(get(data, "token_endpoint_auth_methods_supported", Any[])),
        token_endpoint_auth_signing_alg_values_supported = collect_strings(get(data, "token_endpoint_auth_signing_alg_values_supported", Any[])),
        introspection_endpoint = get(data, "introspection_endpoint", nothing) |> maybe_string,
        revocation_endpoint = get(data, "revocation_endpoint", nothing) |> maybe_string,
        pushed_authorization_request_endpoint = get(data, "pushed_authorization_request_endpoint", nothing) |> maybe_string,
        backchannel_authentication_endpoint = get(data, "backchannel_authentication_endpoint", nothing) |> maybe_string,
        end_session_endpoint = get(data, "end_session_endpoint", nothing) |> maybe_string,
        registration_endpoint = get(data, "registration_endpoint", nothing) |> maybe_string,
        mtls_endpoint_aliases = collect_string_dict(get(data, "mtls_endpoint_aliases", Dict{String,Any}())),
        authorization_response_iss_parameter_supported = get_bool(data, "authorization_response_iss_parameter_supported"),
        request_object_signing_alg_values_supported = collect_strings(get(data, "request_object_signing_alg_values_supported", Any[])),
        request_parameter_supported = get_bool(data, "request_parameter_supported"; default=true),
        request_uri_parameter_supported = get_bool(data, "request_uri_parameter_supported"; default=true),
        require_pushed_authorization_requests = get_bool(data, "require_pushed_authorization_requests"),
        raw = data,
    )
end

function metadata_scopes(resource::Union{ProtectedResourceMetadata,Nothing}, metadata::AuthorizationServerMetadata)
    if resource !== nothing && !isempty(resource.scopes_supported)
        return copy(resource.scopes_supported)
    elseif !isempty(metadata.scopes_supported)
        return copy(metadata.scopes_supported)
    end
    return String[]
end

function effective_scope_list(scopes::Vector{String}, resource::Union{ProtectedResourceMetadata,Nothing}, metadata::AuthorizationServerMetadata)
    if !isempty(scopes)
        return copy(scopes)
    end
    return metadata_scopes(resource, metadata)
end

"""
    OAuthDiscoveryContext

Bundle returned by [`discover_oauth_metadata`](@ref) that tucks together an
authorization server’s metadata, an optional protected resource metadata
document, and some convenience fields such as combined scopes.
"""
Base.@kwdef struct OAuthDiscoveryContext
    authorization_server::AuthorizationServerMetadata
    resource::Union{ProtectedResourceMetadata,Nothing}
    scopes_supported::Vector{String}
    jwks_uri::Union{String,Nothing}
    introspection_endpoint::Union{String,Nothing}
    revocation_endpoint::Union{String,Nothing}
end

function OAuthDiscoveryContext(auth::AuthorizationServerMetadata, resource::Union{ProtectedResourceMetadata,Nothing}=nothing)
    return OAuthDiscoveryContext(
        authorization_server = auth,
        resource = resource,
        scopes_supported = metadata_scopes(resource, auth),
        jwks_uri = auth.jwks_uri,
        introspection_endpoint = auth.introspection_endpoint,
        revocation_endpoint = auth.revocation_endpoint,
    )
end

"""
    TokenEndpointAuth

Marker abstract type for all credential strategies that can be used when a
client hits the token endpoint.  Concrete implementations encapsulate the
data required for HTTP Basic secrets, JWT client assertions, or mutual TLS.
"""
abstract type TokenEndpointAuth end

"""
    ClientSecretAuth(method::Symbol, secret::String)

Wraps the classic client-secret authentication modes (`client_secret_basic`
or `client_secret_post`).  Construct via [`ClientSecretAuth(::AbstractString; method=:client_secret_basic)`](@ref)
to normalize arguments.
"""
struct ClientSecretAuth <: TokenEndpointAuth
    method::Symbol
    secret::String
end

Base.show(io::IO, x::ClientSecretAuth) = show_redacted(io, x, (:method,))

"""
    ClientSecretJWTAuth(secret::Vector{UInt8}, alg::Symbol, expires_in::Int, clock_skew::Int, extra_claims::Dict)

Holds enough information to mint `client_secret_jwt` assertions on demand.
You almost always want to call the keyword constructor
[`ClientSecretJWTAuth(::AbstractString; alg=:HS256, ...)`](@ref) instead of
creating this struct manually.
"""
struct ClientSecretJWTAuth <: TokenEndpointAuth
    secret::Vector{UInt8}
    alg::Symbol
    expires_in::Int
    clock_skew::Int
    extra_claims::Dict{String,Any}
end

Base.show(io::IO, x::ClientSecretJWTAuth) = show_redacted(io, x, (:alg, :expires_in, :clock_skew, :extra_claims))

"""
    PrivateKeyJWTAuth(signer::JWTSigner, alg::Symbol, kid, audience, expires_in, clock_skew, extra_claims)

Encapsulates a `private_key_jwt` credential.  Created through the keyword
constructor that accepts a PEM/DER private key and optional metadata such
as `kid` or `audience`.
"""
struct PrivateKeyJWTAuth <: TokenEndpointAuth
    signer::JWTSigner
    alg::Symbol
    kid::Union{String,Nothing}
    audience::Union{String,Nothing}
    expires_in::Int
    clock_skew::Int
    extra_claims::Dict{String,Any}
end

"""
    TLSClientAuth(; method=:tls_client_auth, sslconfig)

Wraps mutual-TLS client credential material (typically an `MbedTLS.SSLConfig`)
so the token endpoint helpers know both which TLS auth method to announce
and which configuration object to thread into HTTP requests.
"""
struct TLSClientAuth{C} <: TokenEndpointAuth
    method::Symbol
    sslconfig::C
end

# `sslconfig` holds the client's private key
Base.show(io::IO, x::TLSClientAuth) = show_redacted(io, x, (:method,))

"""
    TLSClientAuth(sslconfig; method=:tls_client_auth)

Wraps a mutual-TLS configuration value (for example the result of
`MbedTLS.SSLConfig(clientcert=…, key=…)`) together with the advertised auth
method so token requests automatically add the required `client_id`.
"""
function TLSClientAuth(sslconfig; method::Union{Symbol,AbstractString}=:tls_client_auth)
    method_symbol = method isa Symbol ? method : Symbol(method)
    method_symbol in (:tls_client_auth, :self_signed_tls_client_auth) || throw(ArgumentError("Unsupported TLS client auth method: $(method_symbol)"))
    sslconfig === nothing && throw(ArgumentError("sslconfig must be provided for TLS client authentication"))
    return TLSClientAuth{typeof(sslconfig)}(method_symbol, sslconfig)
end

"""
    DPoPNonceCache(; ttl_seconds=300)

Thread-safe in-memory cache that remembers the most recent nonce each
authorization server demanded for a given origin, allowing the client to
retry DPoP requests automatically.
"""
mutable struct DPoPNonceCache
    lock::Base.ReentrantLock
    entries::Dict{String,Tuple{String,DateTime}}
    ttl::Dates.Second
end

"""
    DPoPNonceCache(; ttl_seconds=300)

Builds a nonce cache with the desired time-to-live.  The cache evicts old
nonces lazily whenever a new nonce is inserted or looked up, so you can
safely reuse it between many HTTP requests.
"""
function DPoPNonceCache(; ttl_seconds::Integer=300)
    ttl_seconds > 0 || throw(ArgumentError("ttl_seconds must be positive"))
    return DPoPNonceCache(Base.ReentrantLock(), Dict{String,Tuple{String,DateTime}}(), Dates.Second(ttl_seconds))
end

"""
    DPoPAuth

Holds everything required to sign DPoP proofs: the EC signer, the public
JWK that will be embedded in proofs, the computed thumbprint, and a nonce
cache.  Build via [`DPoPAuth(; private_key=…, public_jwk=… )`](@ref).
"""
struct DPoPAuth
    signer::ECSigner
    alg::Symbol
    public_jwk::Dict{String,Any}
    kid::Union{String,Nothing}
    thumbprint::String
    iat_skew::Int
    nonce_cache::DPoPNonceCache
end

"""
    RequestObjectSigner

Encapsulates the inputs required to sign JWT request objects (PAR or direct
`request` parameter).  Created through the keyword constructor that accepts
private keys, algorithm selections, optional `kid`, and any extra claims to
embed.
"""
struct RequestObjectSigner
    signer::JWTSigner
    alg::Symbol
    kid::Union{String,Nothing}
    audience::Union{String,Nothing}
    expires_in::Int
    clock_skew::Int
    extra_claims::Dict{String,Any}
end

"""
    RequestObjectSigner(; private_key, alg=:RS256, kid=nothing, audience=nothing, expires_in=300, clock_skew=60, extra_claims=Dict())

Builds a signer from your PEM/DER key material.  The helper figures out the
correct signer type (RSA, EC, or EdDSA) based on `alg`, enforces that the
authorization server allows the algorithm, and normalizes claim names to
strings.
"""
function RequestObjectSigner(; private_key, alg::Union{Symbol,AbstractString}=:RS256, kid=nothing, audience=nothing, expires_in::Integer=300, clock_skew::Integer=60, extra_claims=Dict{String,Any}())
    alg_symbol = Symbol(uppercase(String(alg)))
    signer = if alg_symbol in SUPPORTED_RSA_ALGS
        rsa_signer_from_bytes(private_key)
    elseif alg_symbol in SUPPORTED_EC_ALGS
        curve = alg_symbol == :ES256 ? :P256 : :P384
        ecc_signer_from_bytes(private_key, curve)
    elseif alg_symbol in SUPPORTED_OKP_ALGS
        eddsa_signer_from_bytes(private_key)
    else
        throw(ArgumentError("Unsupported request object signing alg $(alg_symbol)"))
    end
    claims = Dict{String,Any}()
    for (k, v) in extra_claims
        claims[String(k)] = v
    end
    return RequestObjectSigner(
        signer,
        alg_symbol,
        maybe_string(kid),
        maybe_string(audience),
        Int(expires_in),
        Int(clock_skew),
        claims,
    )
end

"""
    ConfidentialClientConfig

Configuration bundle for OAuth clients that can keep credentials secret
(service daemons, servers).  Holds the `client_id`, the chosen token
endpoint credential, default scopes/resources, and advanced knobs such as
DPoP and pushed authorization requests.
"""
struct ConfidentialClientConfig{T<:TokenEndpointAuth}
    client_id::String
    credential::T
    scopes::Vector{String}
    resources::Vector{String}
    authorization_details::Union{Nothing,Any}
    additional_parameters::StringParams
    dpop::Union{DPoPAuth,Nothing}
    verbose::Bool
end

"""
    PublicClientConfig

Configuration for apps that cannot keep a secret (CLIs, native apps, SPAs).
Along with identifiers and scopes it stores optional DPoP credentials,
refresh token persistence hooks, and whether to prefer pushed authorization
requests or signed request objects.
"""
struct PublicClientConfig
    client_id::String
    redirect_uri::Union{String,Nothing}
    scopes::Vector{String}
    resources::Vector{String}
    authorization_details::Union{Nothing,Any}
    additional_parameters::StringParams
    dpop::Union{DPoPAuth,Nothing}
    refresh_token_store::Union{RefreshTokenStore,Nothing}
    allow_plain_pkce::Bool
    use_par::Bool
    request_object_signer::Union{RequestObjectSigner,Nothing}
    verbose::Bool
end

"""
    ClientSecretAuth(secret; method=:client_secret_basic)

Normalizes raw strings or symbols into a `ClientSecretAuth` credential.
Raises `ArgumentError` if you request an unsupported method.
"""
function ClientSecretAuth(secret::AbstractString; method::Union{Symbol,AbstractString}=:client_secret_basic)
    method_symbol = method isa Symbol ? method : Symbol(method)
    method_symbol in (:client_secret_basic, :client_secret_post) || throw(ArgumentError("Unsupported client secret auth method: $(method_symbol)"))
    return ClientSecretAuth(method_symbol, String(secret))
end

const SUPPORTED_CLIENT_SECRET_JWT_ALGS = Set([:HS256, :HS384, :HS512])

"""
    ClientSecretJWTAuth(secret; alg=:HS256, expires_in=300, clock_skew=60, extra_claims=Dict())

Builds a `client_secret_jwt` credential using the supplied shared secret.
`extra_claims` lets you insert additional JWT claims (such as `\"tenant\"`)
into every assertion.
"""
function ClientSecretJWTAuth(secret::AbstractString; alg::Union{Symbol,AbstractString}=:HS256, expires_in::Integer=300, clock_skew::Integer=60, extra_claims=Dict{String,Any}())
    alg_symbol = Symbol(uppercase(String(alg)))
    alg_symbol in SUPPORTED_CLIENT_SECRET_JWT_ALGS || throw(ArgumentError("Unsupported client_secret_jwt alg $(alg_symbol)"))
    claims = Dict{String,Any}()
    for (k, v) in extra_claims
        claims[String(k)] = v
    end
    return ClientSecretJWTAuth(Vector{UInt8}(codeunits(String(secret))), alg_symbol, Int(expires_in), Int(clock_skew), claims)
end

"""
    PrivateKeyJWTAuth(; private_key, alg=:RS256, kid=nothing, audience=nothing, expires_in=300, clock_skew=60, extra_claims=Dict())

Loads the private key material (PKCS#8/PKCS#1/Ed25519) and builds a
`PrivateKeyJWTAuth` credential ready for use with the token endpoint.  Use
this when you received a private key during dynamic client registration.
"""
function PrivateKeyJWTAuth(; private_key, alg::Union{Symbol,AbstractString}=:RS256, kid=nothing, audience=nothing, expires_in::Integer=300, clock_skew::Integer=60, extra_claims=Dict{String,Any}())
    alg_symbol = Symbol(uppercase(String(alg)))
    signer = if alg_symbol in SUPPORTED_RSA_ALGS
        rsa_signer_from_bytes(private_key)
    elseif alg_symbol in SUPPORTED_EC_ALGS
        curve = alg_symbol == :ES256 ? :P256 : :P384
        ecc_signer_from_bytes(private_key, curve)
    elseif alg_symbol in SUPPORTED_OKP_ALGS
        eddsa_signer_from_bytes(private_key)
    else
        throw(ArgumentError("Unsupported private_key_jwt alg $(alg_symbol)"))
    end
    claims = Dict{String,Any}()
    for (k, v) in extra_claims
        claims[String(k)] = v
    end
    return PrivateKeyJWTAuth(
        signer,
        alg_symbol,
        maybe_string(kid),
        maybe_string(audience),
        Int(expires_in),
        Int(clock_skew),
        claims,
    )
end

"""
    DPoPAuth(; private_key, public_jwk, alg=:ES256, kid=nothing, iat_skew=60, nonce_cache=nothing)

Convenience constructor that reads a PEM/DER EC key, normalizes the public
JWK map, computes its thumbprint, and equips the credential with a nonce
cache.  Pass the same instance to both `oauth_request` and token endpoint
helpers so nonce retries can coordinate.
"""
function DPoPAuth(; private_key, public_jwk, alg::Union{Symbol,AbstractString}=:ES256, kid=nothing, iat_skew::Integer=60, nonce_cache::Union{DPoPNonceCache,Nothing}=nothing)
    alg_symbol = alg isa Symbol ? alg : Symbol(alg)
    alg_symbol in SUPPORTED_EC_ALGS || throw(ArgumentError("DPoP requires ECDSA-based alg, got $(alg_symbol)"))
    curve = alg_symbol == :ES256 ? :P256 : :P384
    signer = ecc_signer_from_bytes(private_key, curve)
    jwk = Dict{String,Any}()
    for (k, v) in public_jwk
        jwk[String(k)] = v isa AbstractString ? String(v) : v
    end
    thumbprint = jwk_thumbprint(jwk)
    cache = nonce_cache === nothing ? DPoPNonceCache() : nonce_cache
    return DPoPAuth(signer, alg_symbol, jwk, maybe_string(kid), thumbprint, Int(iat_skew), cache)
end


"""
    ConfidentialClientConfig(; client_id, client_secret=nothing, credential=nothing, scopes=[], resources=[], authorization_details=nothing, additional_parameters=nothing, token_endpoint_auth_method=:client_secret_basic, dpop=nothing, verbose=false)

Keyword constructor that keeps all the validation logic in one place: it
ensures you either provide a ready-made `credential` or enough information
(`client_secret` + `token_endpoint_auth_method`) to build one, copies scope
and resource arrays so you can reuse inputs, and normalizes additional
parameters to `Dict{String,String}`.

# Examples
```julia
conf = ConfidentialClientConfig(
    client_id = \"my-service\",
    client_secret = ENV[\"CLIENT_SECRET\"],
    scopes = [\"payments:write\"],
)
```
"""
function ConfidentialClientConfig(; client_id, client_secret=nothing, credential::Union{TokenEndpointAuth,Nothing}=nothing, scopes=String[], resources=String[], authorization_details=nothing, additional_parameters=nothing, token_endpoint_auth_method=:client_secret_basic, dpop::Union{DPoPAuth,Nothing}=nothing, verbose::Bool=false)
    scope_list = String[String(s) for s in scopes]
    resource_list = String[String(r) for r in resources]
    auth_details_value = normalize_authorization_details_value(authorization_details)
    params = normalize_string_params(additional_parameters)
    effective_credential = credential
    if effective_credential === nothing
        client_secret === nothing && throw(ArgumentError("client_secret must be provided when credential is not supplied"))
        effective_credential = ClientSecretAuth(String(client_secret); method=token_endpoint_auth_method)
    elseif client_secret !== nothing
        throw(ArgumentError("Provide either credential or client_secret, not both"))
    end
    return ConfidentialClientConfig(
        String(client_id),
        effective_credential::TokenEndpointAuth,
        scope_list,
        resource_list,
        auth_details_value,
        params,
        dpop,
        verbose,
    )
end

"""
    PublicClientConfig(; client_id, redirect_uri=nothing, scopes=[], resources=[], authorization_details=nothing, additional_parameters=nothing, dpop=nothing, refresh_token_store=nothing, allow_plain_pkce=false, use_par=false, request_object_signer=nothing, verbose=false)

Keyword constructor for `PublicClientConfig`.  It copies user-provided
scope/resource arrays, normalizes optional redirect URIs, and stores
whatever refresh-token persistence strategy you provide.
"""
function PublicClientConfig(; client_id, redirect_uri=nothing, scopes=String[], resources=String[], authorization_details=nothing, additional_parameters=nothing, dpop::Union{DPoPAuth,Nothing}=nothing, refresh_token_store::Union{RefreshTokenStore,Nothing}=nothing, allow_plain_pkce::Bool=false, use_par::Bool=false, request_object_signer::Union{RequestObjectSigner,Nothing}=nothing, verbose::Bool=false)
    scope_list = String[String(s) for s in scopes]
    resource_list = String[String(r) for r in resources]
    auth_details_value = normalize_authorization_details_value(authorization_details)
    params = normalize_string_params(additional_parameters)
    redirect_value = redirect_uri === nothing ? nothing : String(redirect_uri)
    return PublicClientConfig(
        String(client_id),
        redirect_value,
        scope_list,
        resource_list,
        auth_details_value,
        params,
        dpop,
        refresh_token_store,
        allow_plain_pkce,
        Bool(use_par),
        request_object_signer,
        verbose,
    )
end

load_refresh_token(::RefreshTokenStore, ::PublicClientConfig) = nothing
save_refresh_token!(::RefreshTokenStore, ::PublicClientConfig, ::String) = nothing
clear_refresh_token!(::RefreshTokenStore, ::PublicClientConfig) = nothing
load_refresh_token(::Nothing, ::PublicClientConfig) = nothing
save_refresh_token!(::Nothing, ::PublicClientConfig, ::String) = nothing
clear_refresh_token!(::Nothing, ::PublicClientConfig) = nothing

function load_refresh_token(store::InMemoryRefreshTokenStore, ::PublicClientConfig)
    return store.token[]
end

function save_refresh_token!(store::InMemoryRefreshTokenStore, ::PublicClientConfig, token::String)
    store.token[] = token
end

function clear_refresh_token!(store::InMemoryRefreshTokenStore, ::PublicClientConfig)
    store.token[] = nothing
end

function load_refresh_token(store::FileBasedRefreshTokenStore, config::PublicClientConfig)
    verbose = config_verbose(config)
    return with_refresh_token_lock(store, verbose) do
        ispath(store.path) || return nothing
        raw = try
            read(store.path, String)
        catch err
            verbose && @warn "Failed to read refresh token file" path=store.path err=err
            return nothing
        end
        token = decode_token_document(raw)
        refresh_token = token === nothing ? nothing : token.refresh_token
        if refresh_token === nothing && verbose
            @warn "Refresh token file did not contain a usable token" path=store.path
        end
        return refresh_token
    end
end


function save_refresh_token!(store::FileBasedRefreshTokenStore, config::PublicClientConfig, token::String)
    verbose = config_verbose(config)
    return with_refresh_token_lock(store, verbose) do
        ensure_refresh_token_dir(store.path)
        dir = refresh_token_dir(store.path)
        tmp = tempname(dir)
        try
            open(tmp, "w") do io
                write(io, refresh_token_file_contents(token))
            end
            apply_refresh_token_permissions(tmp, store.permissions, verbose)
            mv(tmp, store.path; force=true)
            apply_refresh_token_permissions(store.path, store.permissions, verbose)
        catch err
            verbose && @warn "Failed to write refresh token file" path=store.path err=err
            rethrow(err)
        finally
            ispath(tmp) && tmp != store.path && rm(tmp; force=true)
        end
    end
end


function clear_refresh_token!(store::FileBasedRefreshTokenStore, config::PublicClientConfig)
    verbose = config_verbose(config)
    return with_refresh_token_lock(store, verbose) do
        ispath(store.path) || return
        try
            rm(store.path; force=true)
        catch err
            verbose && @warn "Failed to delete refresh token file" path=store.path err=err
        end
    end
end

function load_refresh_token(store::CallbackRefreshTokenStore, config::PublicClientConfig)
    return store.load_callback(config)
end

function save_refresh_token!(store::CallbackRefreshTokenStore, config::PublicClientConfig, token::String)
    store.save_callback(config, token)
end

function clear_refresh_token!(store::CallbackRefreshTokenStore, config::PublicClientConfig)
    store.clear_callback(config)
end

refresh_flight(::Union{RefreshTokenStore,Nothing}) = nothing
refresh_flight(store::Union{InMemoryRefreshTokenStore,FileBasedRefreshTokenStore,CallbackRefreshTokenStore}) = store.flight

# Clears the store only while it still holds `rejected`, so a rejected stale token never
# wipes the newer one a concurrent refresh saved. The flight lock orders this after any
# refresh in progress through the same store.
function clear_rejected_refresh_token!(config::PublicClientConfig, rejected::String)
    store = config.refresh_token_store
    flight = refresh_flight(store)
    flight === nothing && return clear_rejected_refresh_token!(store, config, rejected)
    return lock(() -> clear_rejected_refresh_token!(store, config, rejected), flight.lock)
end

function clear_rejected_refresh_token!(store::Union{RefreshTokenStore,Nothing}, config::PublicClientConfig, rejected::String)
    load_refresh_token(store, config) == rejected && clear_refresh_token!(store, config)
    return
end

function clear_rejected_refresh_token!(store::FileBasedRefreshTokenStore, config::PublicClientConfig, rejected::String)
    verbose = config_verbose(config)
    return with_refresh_token_lock(store, verbose) do
        ispath(store.path) || return
        stored = try
            decode_token_document(read(store.path, String))
        catch err
            verbose && @warn "Failed to read refresh token file" path=store.path err=err
            return
        end
        stored !== nothing && stored.refresh_token == rejected && clear_token_response_locked!(store, verbose)
        return
    end
end

"""
    load_refresh_token(config::PublicClientConfig) -> Union{String,Nothing}

Asks the configured `RefreshTokenStore` (if any) for the most recently
saved refresh token.  Most callers should use this overload rather than
talking to the store directly.
"""
function load_refresh_token(config::PublicClientConfig)
    return load_refresh_token(config.refresh_token_store, config)
end

"""
    load_token_response(config::PublicClientConfig) -> Union{TokenResponse,Nothing}

Asks the configured store (if any) for the most recently saved token
response.  Only `FileBasedRefreshTokenStore` currently persists full token
data.
"""
function load_token_response(config::PublicClientConfig)
    return load_token_response(config.refresh_token_store, config)
end

"""
    save_refresh_token!(config::PublicClientConfig, token)

Persists a newly issued refresh token via the configured store.  Passing
`nothing` is a no-op, which makes it safe to feed in `TokenResponse.refresh_token`
directly.
"""
function save_refresh_token!(config::PublicClientConfig, token::Union{String,Nothing})
    token === nothing && return
    save_refresh_token!(config.refresh_token_store, config, token)
end

"""
    clear_refresh_token!(config::PublicClientConfig)

Asks the underlying store to forget whatever refresh token it currently
knows about.  The refresh helpers clear the store themselves when the token
endpoint rejects the token the store still holds with `invalid_grant`.
"""
function clear_refresh_token!(config::PublicClientConfig)
    clear_refresh_token!(config.refresh_token_store, config)
end

config_verbose(::Any) = false

config_verbose(config::ConfidentialClientConfig) = config.verbose
config_verbose(config::PublicClientConfig) = config.verbose

effective_verbose(source, verbose::Union{Bool,Nothing}) = verbose === nothing ? config_verbose(source) : verbose

"""
    AuthorizationRequest

Internal representation of the parameters we eventually encode into an
authorization URL, pushed authorization request, or JWT request object.
Mostly useful if you need to inspect or override pieces of `build_authorization_url`.
"""
Base.@kwdef struct AuthorizationRequest
    authorization_endpoint::String
    response_type::String
    client_id::String
    redirect_uri::String
    scope::Union{String,Nothing}
    state::String
    code_challenge::Union{String,Nothing}
    code_challenge_method::Union{String,Nothing}
    resources::Vector{String}
    authorization_details::Union{Nothing,Any}
    request::Union{String,Nothing}
    request_uri::Union{String,Nothing}
    extra::Dict{String,String}
end

"""
    PKCEVerifier

Thin wrapper around the verifier string returned by
[`generate_pkce_verifier`](@ref).  Helps the compiler prevent you from
accidentally passing a raw verifier where a challenge was expected.
"""
struct PKCEVerifier
    verifier::String
end

Base.show(io::IO, x::PKCEVerifier) = show_redacted(io, x)

"""
    TokenResponse

High-level view of a JSON token endpoint response.  Includes parsed fields
such as `expires_at`, helper accessors for authorization_details/resource
values, and the raw JSON payload so you can spelunk vendor extensions.
"""
Base.@kwdef struct TokenResponse
    access_token::String
    token_type::String
    expires_at::Union{DateTime,Nothing}
    refresh_token::Union{String,Nothing}
    scope::Union{String,Nothing}
    id_token::Union{String,Nothing}
    dpop_jkt::Union{String,Nothing}
    dpop_nonce::Union{String,Nothing}
    authorization_details::Union{Nothing,Any}
    resource::Vector{String}
    issued_token_type::Union{String,Nothing}
    extra::Dict{String,Any}
    raw::JSONObject
end

# `raw` is the whole response document; `extra` holds fields OAuth.jl doesn't model, which can be tokens too
Base.show(io::IO, x::TokenResponse) = show_redacted(io, x,
    (:token_type, :expires_at, :scope, :dpop_jkt, :dpop_nonce, :authorization_details, :resource, :issued_token_type))

function token_file_contents(token::TokenResponse)
    payload = Dict(
        "version" => TOKEN_FILE_VERSION,
        "encoding" => TOKEN_FILE_ENCODING,
        "access_token" => base64standard(token.access_token),
        "refresh_token" => token.refresh_token === nothing ? nothing : base64standard(token.refresh_token),
        "expires_at" => token.expires_at === nothing ? nothing : string(token.expires_at),
        "token_type" => token.token_type,
        "scope" => token.scope,
    )
    return JSON.json(payload) * "\n"
end

"""
    save_token_response!(config::PublicClientConfig, token::TokenResponse)

Persists a full token response (access token, refresh token, and expiry) via
the configured store.
"""
function save_token_response!(config::PublicClientConfig, token::TokenResponse)
    save_token_response!(config.refresh_token_store, config, token)
    return
end

load_token_response(::RefreshTokenStore, ::PublicClientConfig) = nothing
function save_token_response!(store::RefreshTokenStore, config::PublicClientConfig, token::TokenResponse)
    token.refresh_token === nothing && return
    save_refresh_token!(store, config, token.refresh_token)
    return
end
load_token_response(::Nothing, ::PublicClientConfig) = nothing
save_token_response!(::Nothing, ::PublicClientConfig, ::TokenResponse) = nothing

function load_token_response(store::FileBasedRefreshTokenStore, config::PublicClientConfig)
    verbose = config_verbose(config)
    return with_refresh_token_lock(store, verbose) do
        ispath(store.path) || return nothing
        raw = try
            read(store.path, String)
        catch err
            verbose && @warn "Failed to read refresh token file" path=store.path err=err
            return nothing
        end
        stored = decode_token_document(raw)
        stored === nothing && return nothing
        stored.access_token === nothing && return nothing
        data = Dict{String,Any}(
            "access_token" => stored.access_token,
        )
        stored.refresh_token !== nothing && (data["refresh_token"] = stored.refresh_token)
        stored.expires_at !== nothing && (data["expires_at"] = string(stored.expires_at))
        stored.token_type !== nothing && (data["token_type"] = stored.token_type)
        stored.scope !== nothing && (data["scope"] = stored.scope)
        token_json = JSON.parse(Vector{UInt8}(codeunits(JSON.json(data))))
        return TokenResponse(token_json)
    end
end

function save_token_response!(store::FileBasedRefreshTokenStore, config::PublicClientConfig, token::TokenResponse)
    verbose = config_verbose(config)
    return with_refresh_token_lock(store, verbose) do
        ensure_refresh_token_dir(store.path)
        dir = refresh_token_dir(store.path)
        tmp = tempname(dir)
        try
            open(tmp, "w") do io
                write(io, token_file_contents(token))
            end
            apply_refresh_token_permissions(tmp, store.permissions, verbose)
            mv(tmp, store.path; force=true)
            apply_refresh_token_permissions(store.path, store.permissions, verbose)
        catch err
            verbose && @warn "Failed to write refresh token file" path=store.path err=err
            rethrow(err)
        finally
            ispath(tmp) && tmp != store.path && rm(tmp; force=true)
        end
    end
end

"""
    token_expiring(token; skew_seconds=60, now=Dates.now(UTC)) -> Bool

Return `true` when `token.expires_at` is within `skew_seconds` of `now`.
If `expires_at` is missing, returns `false`.
"""
function token_expiring(token::TokenResponse; skew_seconds::Integer=60, now::DateTime=Dates.now(UTC))
    token.expires_at === nothing && return false
    skew = Dates.Second(Int(skew_seconds))
    return now + skew >= token.expires_at
end

"""
    DeviceAuthorizationResponse

Parsed representation of `device_authorization` responses, including the
server-specified polling interval and computed expiration timestamp.  Feed
it straight into [`poll_device_authorization_token`](@ref).
"""
Base.@kwdef struct DeviceAuthorizationResponse
    device_code::String
    user_code::String
    verification_uri::String
    verification_uri_complete::Union{String,Nothing}
    expires_at::DateTime
    interval::Dates.Second
    raw::JSONObject
end

# `raw` repeats the device_code
Base.show(io::IO, x::DeviceAuthorizationResponse) = show_redacted(io, x,
    (:user_code, :verification_uri, :verification_uri_complete, :expires_at, :interval))

const TOKEN_RESPONSE_KNOWN_KEYS = Set([
    "access_token",
    "token_type",
    "expires_in",
    "expires_at",
    "refresh_token",
    "scope",
    "id_token",
    "cnf",
    "dpop_nonce",
    "authorization_details",
    "resource",
    "issued_token_type",
])

function TokenResponse(data::JSONObject; issued_at::DateTime = now(UTC), dpop_nonce::Union{String,Nothing}=nothing)
    expires_at = nothing
    expires_in = parse_expires_in_seconds(get(data, "expires_in", nothing))
    if expires_in !== nothing
        expires_at = issued_at + Dates.Second(expires_in)
    elseif haskey(data, "expires_at")
        expires_at = try_parse_time(data["expires_at"])
    end
    dpop_jkt = extract_cnf_jkt(data)
    response_nonce = get_str(data, "dpop_nonce")
    response_nonce = response_nonce === nothing ? dpop_nonce : response_nonce
    authz_details = haskey(data, "authorization_details") ? data["authorization_details"] : nothing
    resource_value = collect_resource_values(get(data, "resource", nothing))
    issued_type = get_str(data, "issued_token_type")
    extra = build_token_response_extra(data)
    return TokenResponse(
        access_token = String(data["access_token"]),
        token_type = String(get(data, "token_type", "Bearer")),
        expires_at = expires_at,
        refresh_token = get_str(data, "refresh_token"),
        scope = get_str(data, "scope"),
        id_token = get_str(data, "id_token"),
        dpop_jkt = dpop_jkt,
        dpop_nonce = response_nonce,
        authorization_details = authz_details,
        resource = resource_value,
        issued_token_type = issued_type,
        extra = extra,
        raw = data,
    )
end

function DeviceAuthorizationResponse(data::JSONObject; issued_at::DateTime=now(UTC))
    haskey(data, "device_code") || throw(OAuthError(:metadata_error, "device_authorization response missing device_code"))
    haskey(data, "user_code") || throw(OAuthError(:metadata_error, "device_authorization response missing user_code"))
    haskey(data, "verification_uri") || throw(OAuthError(:metadata_error, "device_authorization response missing verification_uri"))
    expires_in = parse_expires_in_seconds(get(data, "expires_in", nothing))
    expires_in === nothing && throw(OAuthError(:metadata_error, "device_authorization response must include expires_in"))
    interval_seconds = parse_interval_seconds(get(data, "interval", nothing))
    return DeviceAuthorizationResponse(
        device_code = String(data["device_code"]),
        user_code = String(data["user_code"]),
        verification_uri = String(data["verification_uri"]),
        verification_uri_complete = get_str(data, "verification_uri_complete"),
        expires_at = issued_at + Dates.Second(expires_in),
        interval = Dates.Second(interval_seconds),
        raw = data,
    )
end

# ---------- helpers ----------

function parse_expires_in_seconds(value)
    value === nothing && return nothing
    seconds = if value isa Integer
        Int(value)
    elseif value isa Real
        isfinite(value) ? floor(Int, value) : nothing
    elseif value isa AbstractString
        parsed = tryparse(Float64, value)
        parsed === nothing && return nothing
        isfinite(parsed) ? floor(Int, parsed) : nothing
    else
        nothing
    end
    seconds === nothing && return nothing
    return seconds < 0 ? nothing : seconds
end

function parse_interval_seconds(value)
    value === nothing && return 5
    seconds = parse_expires_in_seconds(value)
    seconds === nothing && return 5
    return max(seconds, 1)
end

maybe_string(value) = value === nothing ? nothing : String(value)

function collect_strings(xs)
    strings = String[]
    if xs isa AbstractVector
        for item in xs
            item isa AbstractString && push!(strings, String(item))
        end
    end
    return strings
end

function collect_string_dict(xs)
    dict = Dict{String,String}()
    if xs isa AbstractDict
        for (k, v) in xs
            k isa AbstractString || continue
            v isa AbstractString || continue
            dict[String(k)] = String(v)
        end
    end
    return dict
end

function normalize_authorization_details_value(value)
    value === nothing && return nothing
    if value isa AbstractString
        try
            return JSON.parse(String(value))
        catch err
            throw(ArgumentError("authorization_details must be valid JSON: $(err)"))
        end
    else
        return value
    end
end

function collect_resource_values(value)
    if value isa AbstractVector
        strings = String[]
        for item in value
            item isa AbstractString && push!(strings, String(item))
        end
        return strings
    elseif value isa AbstractString
        return [String(value)]
    else
        return String[]
    end
end

function build_token_response_extra(data::JSONObject)
    extra = Dict{String,Any}()
    for (k, v) in data
        key = String(k)
        key in TOKEN_RESPONSE_KNOWN_KEYS && continue
        extra[key] = v
    end
    return extra
end

function get_str(data::JSONObject, key::String)
    haskey(data, key) || return nothing
    value = data[key]
    return value isa AbstractString ? String(value) : nothing
end

function get_bool(data::JSONObject, key::String; default::Bool=false)
    haskey(data, key) || return default
    value = data[key]
    return value isa Bool ? value : default
end

function extract_cnf_jkt(data::JSONObject)
    haskey(data, "cnf") || return nothing
    cnf = data["cnf"]
    if cnf isa JSONObject
        return get_str(cnf, "jkt")
    elseif cnf isa AbstractDict
        value = get(cnf, "jkt", nothing)
        return value isa AbstractString ? String(value) : nothing
    end
    return nothing
end

function persist_refresh_token!(config::PublicClientConfig, response::TokenResponse)
    save_token_response!(config, response)
    return
end

function try_parse_time(value)
    value isa AbstractString || return nothing
    try
        return DateTime(String(value))
    catch
        return nothing
    end
end

function build_client_assertion(
    auth::PrivateKeyJWTAuth,
    client_id::AbstractString,
    audience::AbstractString,
    now::DateTime,
)
    header = Dict{String,Any}("typ" => "JWT")
    auth.kid !== nothing && (header["kid"] = auth.kid)
    issued_at = Int(floor(Dates.datetime2unix(now))) - max(auth.clock_skew, 0)
    expires_at = issued_at + max(auth.expires_in, 0)
    payload = Dict{String,Any}(
        "iss" => String(client_id),
        "sub" => String(client_id),
        "aud" => String(audience),
        "iat" => issued_at,
        "exp" => expires_at,
        "jti" => random_state(),
    )
    for (k, v) in auth.extra_claims
        payload[String(k)] = v
    end
    return build_jws_compact(header, payload, auth.signer, auth.alg)
end

function sign_hmac_jws(alg::Symbol, key::Vector{UInt8}, data::Vector{UInt8})
    if alg == :HS256
        return SHA.hmac_sha256(key, data)
    elseif alg == :HS384
        return SHA.hmac_sha384(key, data)
    elseif alg == :HS512
        return SHA.hmac_sha512(key, data)
    else
        throw(ArgumentError("Unsupported HMAC alg $(alg)"))
    end
end

function build_hmac_jws_compact(header::Dict{String,Any}, payload::Dict{String,Any}, key::Vector{UInt8}, alg::Symbol)
    header["alg"] = String(alg)
    header_json = JSON.json(header)
    payload_json = JSON.json(payload)
    encoded_header = base64urlencode(header_json)
    encoded_payload = base64urlencode(payload_json)
    signing_input = Vector{UInt8}(codeunits(string(encoded_header, ".", encoded_payload)))
    signature = sign_hmac_jws(alg, key, signing_input)
    encoded_signature = base64urlencode(signature)
    return string(encoded_header, ".", encoded_payload, ".", encoded_signature)
end

function build_client_assertion(
    auth::ClientSecretJWTAuth,
    client_id::AbstractString,
    audience::AbstractString,
    now::DateTime,
)
    header = Dict{String,Any}("typ" => "JWT")
    issued_at = Int(floor(Dates.datetime2unix(now))) - max(auth.clock_skew, 0)
    expires_at = issued_at + max(auth.expires_in, 0)
    payload = Dict{String,Any}(
        "iss" => String(client_id),
        "sub" => String(client_id),
        "aud" => String(audience),
        "iat" => issued_at,
        "exp" => expires_at,
        "jti" => random_state(),
    )
    for (k, v) in auth.extra_claims
        payload[String(k)] = v
    end
    return build_hmac_jws_compact(header, payload, auth.secret, auth.alg)
end

# The form of `url` that a DPoP proof's `htu` claim carries and is compared in
# (RFC 9449 Sections 4.2 and 4.3): no query and no fragment, with the scheme and
# host in lowercase and a default port left out.
function normalize_dpop_url(url::AbstractString)
    uri = HTTP.URI(String(url))
    scheme = lowercase(String(uri.scheme))
    host = uri.host === nothing ? "" : lowercase(String(uri.host))
    path = String(uri.path)
    if isempty(path)
        path = "/"
    end
    base = string(scheme, "://", host)
    port_value = uri.port
    if port_value isa AbstractString
        if isempty(port_value)
            port_value = nothing
        else
            parsed = tryparse(Int, port_value)
            port_value = parsed === nothing ? port_value : parsed
        end
    end
    if port_value !== nothing && !is_default_port(scheme, port_value)
        base = string(base, ":", port_value)
    end
    return base * path
end

function is_default_port(scheme::AbstractString, port)
    if scheme == "https"
        return port == 443
    elseif scheme == "http"
        return port == 80
    else
        return false
    end
end

function create_dpop_proof(
    auth::DPoPAuth,
    method::AbstractString,
    url::AbstractString,
    now::DateTime;
    nonce=nothing,
    access_token=nothing,
)
    header = Dict{String,Any}(
        "typ" => "dpop+jwt",
        "jwk" => auth.public_jwk,
    )
    auth.kid !== nothing && (header["kid"] = auth.kid)
    iat = Int(floor(Dates.datetime2unix(now))) - max(auth.iat_skew, 0)
    payload = Dict{String,Any}(
        "htu" => normalize_dpop_url(url),
        "htm" => uppercase(String(method)),
        "iat" => iat,
        "jti" => random_state(),
    )
    nonce !== nothing && (payload["nonce"] = String(nonce))
    if access_token !== nothing
        digest = SHA.sha256(codeunits(String(access_token)))
        payload["ath"] = base64url(digest)
    end
    return build_jws_compact(header, payload, auth.signer, auth.alg)
end

dpop_thumbprint(auth::DPoPAuth) = auth.thumbprint

function dpop_origin_key(url::AbstractString)
    uri = try
        HTTP.URI(String(url))
    catch
        return lowercase(String(url))
    end
    scheme = String(uri.scheme)
    host = uri.host === nothing ? "" : String(uri.host)
    isempty(scheme) && isempty(host) && return lowercase(String(url))
    normalized_scheme = lowercase(scheme)
    normalized_host = lowercase(host)
    port_value = uri.port
    port = if port_value isa Integer
        port_value
    elseif port_value isa AbstractString
        tryparse(Int, port_value)
    else
        nothing
    end
    default_port = normalized_scheme == "https" ? 443 : (normalized_scheme == "http" ? 80 : nothing)
    port_part = (port === nothing || port == default_port) ? "" : string(":", port)
    return string(normalized_scheme, "://", normalized_host, port_part)
end

function cleanup_dpop_nonce_cache!(cache::DPoPNonceCache, now::DateTime)
    expired = String[]
    for (key, (_nonce, stored_at)) in cache.entries
        if stored_at + cache.ttl < now
            push!(expired, key)
        end
    end
    for key in expired
        delete!(cache.entries, key)
    end
end

function cache_dpop_nonce!(cache::DPoPNonceCache, url::AbstractString, nonce::AbstractString; now::DateTime=now(UTC))
    lock(cache.lock) do
        cleanup_dpop_nonce_cache!(cache, now)
        cache.entries[dpop_origin_key(url)] = (String(nonce), now)
    end
end

function cached_dpop_nonce(cache::DPoPNonceCache, url::AbstractString; now::DateTime=now(UTC))
    lock(cache.lock) do
        cleanup_dpop_nonce_cache!(cache, now)
        entry = get(cache.entries, dpop_origin_key(url), nothing)
        entry === nothing && return nothing
        nonce, _stored_at = entry
        return nonce
    end
end

cache_dpop_nonce!(auth::DPoPAuth, url::AbstractString, nonce::AbstractString; now::DateTime=now(UTC)) =
    cache_dpop_nonce!(auth.nonce_cache, url, nonce; now=now)

cached_dpop_nonce(auth::DPoPAuth, url::AbstractString; now::DateTime=now(UTC)) =
    cached_dpop_nonce(auth.nonce_cache, url; now=now)

"""
    AuthorizationSession

Returned by [`start_pkce_authorization`](@ref).  Captures the generated PKCE
verifier, state, discovery metadata, and optional loopback listener so you
have everything needed to call [`wait_for_authorization_code`](@ref) or
[`finalize_pkce_session`](@ref).
"""
Base.@kwdef struct AuthorizationSession
    authorization_url::String
    redirect_uri::String
    verifier::PKCEVerifier
    state::String
    authorization_server::AuthorizationServerMetadata
    resource::Union{ProtectedResourceMetadata,Nothing}
    client_config::PublicClientConfig
    listener::Union{LoopbackListener,Nothing}
    discovery::Union{OAuthDiscoveryContext,Nothing} = nothing
end

config_verbose(session::AuthorizationSession) = config_verbose(session.client_config)

function session_discovery(session::AuthorizationSession)
    if session.discovery === nothing
        return OAuthDiscoveryContext(session.authorization_server, session.resource)
    end
    return session.discovery
end
