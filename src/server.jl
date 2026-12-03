# Server-side helpers for Protected Resource Metadata, Authorization Server metadata,
# middleware, token validation, and JWT access token issuance.

const DEFAULT_PRM_PATH = "/.well-known/oauth-protected-resource"
const DEFAULT_AS_METADATA_PATH = "/.well-known/oauth-authorization-server"
"""
    DEFAULT_JWKS_PATH

Default URL path used when exposing a JWKS via [`register_jwks_endpoint!`](@ref)
or [`public_jwk`](@ref).
"""
const DEFAULT_JWKS_PATH = "/.well-known/jwks.json"
const DEFAULT_REALM = "protected"

normalize_string_vector(values::Nothing) = String[]
function normalize_string_vector(values)
    if values isa AbstractString
        return [String(values)]
    elseif values isa AbstractVector
        return [String(v) for v in values]
    else
        throw(ArgumentError("Expected string or array of strings"))
    end
end

function normalize_metadata_dict(data)
    dict = Dict{String,Any}()
    data === nothing && return dict
    for (k, v) in data
        dict[String(k)] = v
    end
    return dict
end

json_response(body; status::Integer=200) = HTTP.Response(status, prepare_headers(["Content-Type" => "application/json"]), JSON.json(body))

function json_no_store_response(body; status::Integer=200)
    headers = prepare_headers([
        "Content-Type" => "application/json",
        "Cache-Control" => "no-store",
        "Pragma" => "no-cache",
    ])
    return HTTP.Response(status, headers, JSON.json(body))
end

struct AuthorizationCredentials
    scheme::String
    token::String
end

Base.show(io::IO, x::AuthorizationCredentials) = show_redacted(io, x, (:scheme,))

function authorization_credentials(req::HTTP.Request)
    auth = strip(header_value(req.headers, "Authorization", ""))
    isempty(auth) && return nothing
    # RFC 9110 allows one or more spaces between the scheme and the credentials
    parts = split(auth, ' '; limit=2)
    length(parts) == 2 || return nothing
    scheme = String(parts[1])
    token = String(strip(parts[2]))
    (isempty(scheme) || isempty(token)) && return nothing
    return AuthorizationCredentials(scheme, token)
end

# Splits decoded HTTP Basic credentials at the first colon. Returns `nothing`
# when there is no colon.
function split_basic_credentials(decoded::String)
    idx = findfirst(==(':'), decoded)
    idx === nothing && return nothing
    # prevind/nextind: the neighbouring character may be multi-byte
    return (SubString(decoded, firstindex(decoded), prevind(decoded, idx)),
            SubString(decoded, nextind(decoded, idx)))
end

function bearer_token(req::HTTP.Request)
    creds = authorization_credentials(req)
    if creds !== nothing && ascii_lc_isequal(creds.scheme, "bearer")
        return creds.token
    end
    return ""
end

# Parameters of an application/x-www-form-urlencoded body; the last value of a
# repeated name wins. Throws `OAuthError(:invalid_request)` on a malformed escape.
parse_form_urlencoded(body_bytes) =
    last_value_dict(parse_parameter_pairs(String(copy(body_bytes))))

function request_body_bytes(req::HTTP.Request)
    if req.body isa Vector{UInt8}
        return req.body
    elseif req.body === nothing
        return UInt8[]
    else
        return Vector{UInt8}(codeunits(String(req.body)))
    end
end

function request_method(req::HTTP.Request)
    if hasproperty(req, :method)
        return String(getproperty(req, :method))
    elseif isdefined(HTTP, :method)
        return String(getproperty(HTTP, :method)(req))
    else
        throw(ArgumentError("HTTP request type does not expose a method"))
    end
end

function decode_form_component(component::AbstractString, field::AbstractString)
    normalized = replace(String(component), '+' => ' ')
    try
        return HTTP.unescapeuri(normalized)
    catch err
        throw(OAuthError(:invalid_request, "Invalid percent-encoding in $(field): $(err)"))
    end
end

function parse_parameter_pairs(text::AbstractString)
    pairs = Pair{String,String}[]
    isempty(text) && return pairs
    for segment in split(text, '&')
        isempty(segment) && continue
        key = segment
        value = ""
        idx = findfirst(==('='), segment)
        if idx !== nothing
            # prevind/nextind: the neighbouring character may be multi-byte
            key = SubString(segment, firstindex(segment), prevind(segment, idx))
            value = SubString(segment, nextind(segment, idx))
        end
        decoded_key = decode_form_component(key, "parameter key")
        decoded_value = decode_form_component(value, decoded_key)
        push!(pairs, decoded_key => decoded_value)
    end
    return pairs
end

function request_param_pairs(req::HTTP.Request)
    pairs = Pair{String,String}[]
    target = String(req.target)
    uri = try
        HTTP.URI(target)
    catch
        HTTP.URI("/" * target)
    end
    query = String(uri.query)
    if !isempty(query)
        append!(pairs, parse_parameter_pairs(query))
    end
    if request_method(req) == "POST"
        content_type = lowercase(String(header_value(req.headers, "Content-Type", "")))
        if startswith(content_type, "application/x-www-form-urlencoded")
            body = request_body_bytes(req)
            append!(pairs, parse_parameter_pairs(String(body)))
        end
    end
    return pairs
end

function last_value_dict(pairs::Vector{Pair{String,String}})
    dict = Dict{String,String}()
    for (k, v) in pairs
        dict[k] = v
    end
    return dict
end

function multi_value_dict(pairs::Vector{Pair{String,String}})
    dict = Dict{String,Vector{String}}()
    for (k, v) in pairs
        values = get!(dict, k, String[])
        push!(values, v)
    end
    return dict
end

function encode_query_pairs(pairs::Vector{Pair{String,String}})
    isempty(pairs) && return ""
    parts = String[]
    for (k, v) in pairs
        push!(parts, escape_pair(String(k) => String(v)))
    end
    return join(parts, '&')
end

function append_query_params(url::AbstractString, params::Vector{Pair{String,String}})
    isempty(params) && return String(url)
    query = encode_query_pairs(params)
    base = String(url)
    fragment_idx = findfirst('#', base)
    prefix = fragment_idx === nothing ? base : base[1:fragment_idx-1]
    fragment = fragment_idx === nothing ? "" : base[fragment_idx:end]
    separator = if occursin('?', prefix)
        endswith(prefix, '?') || endswith(prefix, '&') ? "" : "&"
    else
        "?"
    end
    return string(prefix, separator, query, fragment)
end

const UNIX_EPOCH = DateTime(1970, 1, 1, 0, 0, 0)

datetime_to_unix(dt::DateTime) = Dates.value(dt - UNIX_EPOCH) ÷ 1000

"""
    ProtectedResourceConfig

Declarative description of a protected resource that you expose from your
own server.  You can register it with [`register_protected_resource_metadata!`](@ref)
to serve RFC 8414 metadata without manually building JSON.
"""
struct ProtectedResourceConfig
    resource::Union{String,Nothing}
    authorization_servers::Vector{String}
    scopes_supported::Vector{String}
    metadata::Dict{String,Any}
    path::String
end

function ensure_metadata_url(value, field::AbstractString)
    ensure_https_url(String(value), field; allow_loopback=true)
    return String(value)
end

"""
    ProtectedResourceConfig(; resource=nothing, authorization_servers, scopes_supported=[], resource_documentation=nothing, resource_registration_endpoint=nothing, extra=nothing, path=DEFAULT_PRM_PATH)

Validates URLs, normalizes string inputs, and builds a metadata document
ready to publish.
"""
function ProtectedResourceConfig(; resource=nothing, authorization_servers, scopes_supported=String[], resource_documentation=nothing, resource_registration_endpoint=nothing, extra=nothing, path::AbstractString=DEFAULT_PRM_PATH)
    authz = normalize_string_vector(authorization_servers)
    isempty(authz) && throw(ArgumentError("authorization_servers must not be empty"))
    authz = [ensure_metadata_url(url, "ProtectedResourceConfig.authorization_servers") for url in authz]
    scopes = normalize_string_vector(scopes_supported)
    metadata = normalize_metadata_dict(extra)
    if resource !== nothing
        resource = ensure_metadata_url(resource, "ProtectedResourceConfig.resource")
        metadata["resource"] = resource
    end
    metadata["authorization_servers"] = authz
    !isempty(scopes) && (metadata["scopes_supported"] = scopes)
    resource_documentation !== nothing && (metadata["resource_documentation"] = ensure_metadata_url(resource_documentation, "ProtectedResourceConfig.resource_documentation"))
    resource_registration_endpoint !== nothing && (metadata["resource_registration_endpoint"] = ensure_metadata_url(resource_registration_endpoint, "ProtectedResourceConfig.resource_registration_endpoint"))
    return ProtectedResourceConfig(resource === nothing ? nothing : resource, authz, scopes, metadata, ensure_slash(path))
end

protected_resource_document(config::ProtectedResourceConfig) = copy(config.metadata)

"""
    register_protected_resource_metadata!(router, config; path=config.path) -> Function

Registers an HTTP GET handler on the provided `router` that serves the JSON
representation of `config`.  Returns the handler function so you can
deregister it later if needed.
"""
function register_protected_resource_metadata!(router::HTTP.Router, config::ProtectedResourceConfig; path::AbstractString=config.path)
    handler = _ -> json_response(protected_resource_document(config))
    HTTP.register!(router, "GET", ensure_slash(path), handler)
    return handler
end

"""
    AuthorizationServerConfig

Server-side counterpart to [`AuthorizationServerMetadata`](@ref).  Populate
the fields your authorization server supports and serve them through
[`register_authorization_server_metadata!`](@ref).
"""
struct AuthorizationServerConfig
    issuer::String
    authorization_endpoint::Union{String,Nothing}
    token_endpoint::Union{String,Nothing}
    jwks_uri::Union{String,Nothing}
    device_authorization_endpoint::Union{String,Nothing}
    introspection_endpoint::Union{String,Nothing}
    revocation_endpoint::Union{String,Nothing}
    pushed_authorization_request_endpoint::Union{String,Nothing}
    backchannel_authentication_endpoint::Union{String,Nothing}
    end_session_endpoint::Union{String,Nothing}
    registration_endpoint::Union{String,Nothing}
    response_types_supported::Vector{String}
    grant_types_supported::Vector{String}
    code_challenge_methods_supported::Vector{String}
    token_endpoint_auth_methods_supported::Vector{String}
    token_endpoint_auth_signing_alg_values_supported::Vector{String}
    scopes_supported::Vector{String}
    request_object_signing_alg_values_supported::Vector{String}
    request_parameter_supported::Union{Bool,Nothing}
    request_uri_parameter_supported::Union{Bool,Nothing}
    require_pushed_authorization_requests::Union{Bool,Nothing}
    mtls_endpoint_aliases::Dict{String,String}
    authorization_response_iss_parameter_supported::Union{Bool,Nothing}
    metadata::Dict{String,Any}
    path::String
end

"""
    AuthorizationServerConfig(; issuer, authorization_endpoint=nothing, token_endpoint=nothing, ... , path=DEFAULT_AS_METADATA_PATH)

Keyword constructor that enforces HTTPS on every endpoint URL and allows
you to attach arbitrary extra metadata via `extra`.
"""
function AuthorizationServerConfig(; issuer, authorization_endpoint=nothing, token_endpoint=nothing, jwks_uri=nothing, device_authorization_endpoint=nothing, introspection_endpoint=nothing, revocation_endpoint=nothing, pushed_authorization_request_endpoint=nothing, backchannel_authentication_endpoint=nothing, end_session_endpoint=nothing, registration_endpoint=nothing, response_types_supported=String[], grant_types_supported=String[], code_challenge_methods_supported=String[], token_endpoint_auth_methods_supported=String[], token_endpoint_auth_signing_alg_values_supported=String[], scopes_supported=String[], request_object_signing_alg_values_supported=String[], request_parameter_supported=nothing, request_uri_parameter_supported=nothing, require_pushed_authorization_requests=nothing, mtls_endpoint_aliases=nothing, authorization_response_iss_parameter_supported=nothing, extra=nothing, path::AbstractString=DEFAULT_AS_METADATA_PATH)
    metadata = normalize_metadata_dict(extra)
    issuer_string = ensure_metadata_url(issuer, "AuthorizationServerConfig.issuer")
    metadata["issuer"] = issuer_string
    authorization_endpoint = authorization_endpoint === nothing ? nothing : ensure_metadata_url(authorization_endpoint, "AuthorizationServerConfig.authorization_endpoint")
    token_endpoint = token_endpoint === nothing ? nothing : ensure_metadata_url(token_endpoint, "AuthorizationServerConfig.token_endpoint")
    jwks_uri = jwks_uri === nothing ? nothing : ensure_metadata_url(jwks_uri, "AuthorizationServerConfig.jwks_uri")
    device_authorization_endpoint = device_authorization_endpoint === nothing ? nothing : ensure_metadata_url(device_authorization_endpoint, "AuthorizationServerConfig.device_authorization_endpoint")
    introspection_endpoint = introspection_endpoint === nothing ? nothing : ensure_metadata_url(introspection_endpoint, "AuthorizationServerConfig.introspection_endpoint")
    revocation_endpoint = revocation_endpoint === nothing ? nothing : ensure_metadata_url(revocation_endpoint, "AuthorizationServerConfig.revocation_endpoint")
    pushed_authorization_request_endpoint = pushed_authorization_request_endpoint === nothing ? nothing : ensure_metadata_url(pushed_authorization_request_endpoint, "AuthorizationServerConfig.pushed_authorization_request_endpoint")
    backchannel_authentication_endpoint = backchannel_authentication_endpoint === nothing ? nothing : ensure_metadata_url(backchannel_authentication_endpoint, "AuthorizationServerConfig.backchannel_authentication_endpoint")
    end_session_endpoint = end_session_endpoint === nothing ? nothing : ensure_metadata_url(end_session_endpoint, "AuthorizationServerConfig.end_session_endpoint")
    registration_endpoint = registration_endpoint === nothing ? nothing : ensure_metadata_url(registration_endpoint, "AuthorizationServerConfig.registration_endpoint")
    for (key, value) in (
        ("authorization_endpoint", authorization_endpoint),
        ("token_endpoint", token_endpoint),
        ("jwks_uri", jwks_uri),
        ("device_authorization_endpoint", device_authorization_endpoint),
        ("introspection_endpoint", introspection_endpoint),
        ("revocation_endpoint", revocation_endpoint),
        ("pushed_authorization_request_endpoint", pushed_authorization_request_endpoint),
        ("backchannel_authentication_endpoint", backchannel_authentication_endpoint),
        ("end_session_endpoint", end_session_endpoint),
        ("registration_endpoint", registration_endpoint),
    )
        value === nothing || (metadata[key] = value)
    end
    !isempty(response_types_supported) && (metadata["response_types_supported"] = normalize_string_vector(response_types_supported))
    !isempty(grant_types_supported) && (metadata["grant_types_supported"] = normalize_string_vector(grant_types_supported))
    !isempty(code_challenge_methods_supported) && (metadata["code_challenge_methods_supported"] = normalize_string_vector(code_challenge_methods_supported))
    !isempty(token_endpoint_auth_methods_supported) && (metadata["token_endpoint_auth_methods_supported"] = normalize_string_vector(token_endpoint_auth_methods_supported))
    !isempty(token_endpoint_auth_signing_alg_values_supported) && (metadata["token_endpoint_auth_signing_alg_values_supported"] = normalize_string_vector(token_endpoint_auth_signing_alg_values_supported))
    !isempty(scopes_supported) && (metadata["scopes_supported"] = normalize_string_vector(scopes_supported))
    !isempty(request_object_signing_alg_values_supported) && (metadata["request_object_signing_alg_values_supported"] = normalize_string_vector(request_object_signing_alg_values_supported))
    request_parameter_supported !== nothing && (metadata["request_parameter_supported"] = Bool(request_parameter_supported))
    request_uri_parameter_supported !== nothing && (metadata["request_uri_parameter_supported"] = Bool(request_uri_parameter_supported))
    require_pushed_authorization_requests !== nothing && (metadata["require_pushed_authorization_requests"] = Bool(require_pushed_authorization_requests))
    alias_dict = Dict{String,String}()
    if mtls_endpoint_aliases !== nothing
        for (k, v) in mtls_endpoint_aliases
            k isa AbstractString || continue
            v isa AbstractString || continue
            alias_dict[String(k)] = ensure_metadata_url(v, "AuthorizationServerConfig.mtls_endpoint_aliases.$k")
        end
        !isempty(alias_dict) && (metadata["mtls_endpoint_aliases"] = alias_dict)
    end
    if authorization_response_iss_parameter_supported !== nothing
        metadata["authorization_response_iss_parameter_supported"] = Bool(authorization_response_iss_parameter_supported)
    end
    return AuthorizationServerConfig(
        issuer_string,
        authorization_endpoint,
        token_endpoint,
        jwks_uri,
        device_authorization_endpoint,
        introspection_endpoint,
        revocation_endpoint,
        pushed_authorization_request_endpoint,
        backchannel_authentication_endpoint,
        end_session_endpoint,
        registration_endpoint,
        normalize_string_vector(response_types_supported),
        normalize_string_vector(grant_types_supported),
        normalize_string_vector(code_challenge_methods_supported),
        normalize_string_vector(token_endpoint_auth_methods_supported),
        normalize_string_vector(token_endpoint_auth_signing_alg_values_supported),
        normalize_string_vector(scopes_supported),
        normalize_string_vector(request_object_signing_alg_values_supported),
        request_parameter_supported === nothing ? nothing : Bool(request_parameter_supported),
        request_uri_parameter_supported === nothing ? nothing : Bool(request_uri_parameter_supported),
        require_pushed_authorization_requests === nothing ? nothing : Bool(require_pushed_authorization_requests),
        alias_dict,
        authorization_response_iss_parameter_supported === nothing ? nothing : Bool(authorization_response_iss_parameter_supported),
        metadata,
        ensure_slash(path),
    )
end

"""
    register_authorization_server_metadata!(router, config; path=config.path) -> Function

Adds a GET endpoint to `router` that returns the authorization server
metadata JSON derived from `config`.
"""
function register_authorization_server_metadata!(router::HTTP.Router, config::AuthorizationServerConfig; path::AbstractString=config.path)
    handler = _ -> json_response(config.metadata)
    HTTP.register!(router, "GET", ensure_slash(path), handler)
    return handler
end

"""
    register_jwks_endpoint!(router, keys; path=DEFAULT_JWKS_PATH) -> Function

Publishes a JSON Web Key Set generated from the objects in `keys`.  Each
element can already be a dictionary or a struct with stringifiable fields.
"""
function register_jwks_endpoint!(router::HTTP.Router, keys; path::AbstractString=DEFAULT_JWKS_PATH)
    key_docs = Vector{Dict{String,Any}}()
    for key in keys
        doc = Dict{String,Any}()
        for (k, v) in key
            doc[String(k)] = v
        end
        push!(key_docs, doc)
    end
    handler = _ -> json_response(Dict("keys" => key_docs))
    HTTP.register!(router, "GET", ensure_slash(path), handler)
    return handler
end

"""
    JWTAccessTokenIssuer

Holds the signing material and metadata required to mint JWT access tokens
for your resource server.  Combine with [`issue_access_token`](@ref) and
[`public_jwk`](@ref) to build your own auth server in a few lines.
"""
# Parametric on the signer so token minting dispatches statically (juliac
# --trim); an abstract signer field would make every sign_jws call dynamic.
mutable struct JWTAccessTokenIssuer{S<:JWTSigner}
    issuer::String
    audience::Vector{String}
    signer::S
    alg::Symbol
    kid::Union{String,Nothing}
    expires_in::Int
    public_jwk::Union{Dict{String,Any},Nothing}
end

"""
    JWTAccessTokenIssuer(; issuer, audience, private_key=nothing, signer=nothing,
                         alg=:RS256, kid=nothing, expires_in=3600, public_jwk=nothing)

Provide exactly one of `private_key` or a pre-built `signer`. The constructor
checks that the signer, algorithm, and EC curve agree. It derives the public JWK
unless you supply one, and stores other helpful metadata.
"""
function JWTAccessTokenIssuer(; issuer, audience, private_key=nothing, signer::Union{Nothing,JWTSigner}=nothing, alg::Union{Symbol,AbstractString}=:RS256, kid=nothing, expires_in::Integer=3600, public_jwk=nothing)
    alg_symbol = Symbol(uppercase(String(alg)))
    (private_key === nothing) == (signer === nothing) &&
        throw(ArgumentError("JWTAccessTokenIssuer needs exactly one of private_key or signer"))
    # A caller may pass a pre-built signer (`rsa_signer_from_bytes(pem)`, ...);
    # the issuer's type is then concrete at the call site, where selecting the
    # signer from the runtime `alg` would make it a union of the three signer
    # types — the shape a statically compiled (juliac --trim) server needs.
    signer = if signer !== nothing
        signer
    elseif alg_symbol in SUPPORTED_RSA_ALGS
        rsa_signer_from_bytes(private_key)
    elseif alg_symbol in SUPPORTED_EC_ALGS
        curve = alg_symbol == :ES256 ? :P256 : :P384
        ecc_signer_from_bytes(private_key, curve)
    elseif alg_symbol in SUPPORTED_OKP_ALGS
        eddsa_signer_from_bytes(private_key)
    else
        throw(ArgumentError("Unsupported signing alg $(alg_symbol)"))
    end
    signer_supports_alg(signer, alg_symbol) || throw(ArgumentError(
        "$(typeof(signer)) cannot sign with $(token_alg_string(alg_symbol))"))
    aud = normalize_string_vector(audience)
    kid_value = maybe_string(kid)
    jwk_dict = public_jwk === nothing ? derive_signing_jwk(private_key, signer, alg_symbol, kid_value) : normalize_metadata_dict(public_jwk)
    # explicit conversion: a parametric struct's implicit constructor does not
    # convert field arguments (derive_signing_jwk may return Dict{String,String})
    jwk_any = jwk_dict === nothing ? nothing : convert(Dict{String,Any}, jwk_dict)
    return JWTAccessTokenIssuer(String(issuer), aud, signer, alg_symbol, kid_value, Int(expires_in), jwk_any)
end

"""
    AccessTokenRecord

Stored representation of an issued access token.
"""
struct AccessTokenRecord{C}
    token::String
    scope::Vector{String}
    issued_at::DateTime
    expires_at::DateTime
    client_id::Union{String,Nothing}
    subject::Union{String,Nothing}
    claims::C
    revoked::Bool
    confirmation_jkt::Union{String,Nothing}
end

Base.show(io::IO, x::AccessTokenRecord) = show_redacted(io, x,
    (:scope, :issued_at, :expires_at, :client_id, :subject, :claims, :revoked, :confirmation_jkt))

# Default: the claims persist as they were issued, an open `Dict{String,Any}`.
AccessTokenRecord(token, scope, issued_at, expires_at, client_id, subject, claims::Dict{String,Any}, revoked, confirmation_jkt) =
    AccessTokenRecord{Dict{String,Any}}(token, scope, issued_at, expires_at, client_id, subject, claims, revoked, confirmation_jkt)

"""
    OAuth.claimstype(store::AccessTokenStore) -> Type

The claims type `C` of the `AccessTokenRecord{C}` values a token store holds.
`Dict{String,Any}` by default; a custom claims struct when the store was built
with `AuthorizationServerStores(backend; claims=MyClaims)` or typed directly as
`AbstractStore{AccessTokenRecord{MyClaims}}`.

A custom claims type must be a concrete struct whose field names match the JWT
claim names it retains. Stored values must satisfy the declared field types.
Unknown claims are dropped, and an absent claim supplies `nothing`, so optional
fields should include `Nothing`. This exact shape keeps construction statically
dispatchable under `juliac --trim`.
"""
claimstype(::AbstractStore{AccessTokenRecord{C}}) where {C} = C
claimstype(::AbstractStore{AccessTokenRecord}) = Dict{String,Any}

# Convert an issued claim set into the store's claims type. The default keeps
# the dict as is. For a custom struct, first project the heterogeneous dict to
# statically typed field values, then call the struct's normal positional
# constructor. This avoids dynamic field dispatch under `juliac --trim`; a
# JSON-backed store can still round-trip the result through StructUtils' typed
# reads and writes.
storedclaims(::Type{Dict{String,Any}}, claims::Dict{String,Any}) = claims
@generated function storedclaims(::Type{C}, claims::Dict{String,Any}) where {C}
    C isa DataType && isconcretetype(C) && isstructtype(C) ||
        return :(StructUtils.make(C, claims))
    values = Any[]
    for i in 1:fieldcount(C)
        key = String(fieldname(C, i))
        field_type = fieldtype(C, i)
        push!(values, :(get(claims, $key, nothing)::$field_type))
    end
    return :($C($(values...)))
end

const REGISTERED_ACCESS_TOKEN_CLAIMS = (
    "iss",
    "sub",
    "aud",
    "exp",
    "iat",
    "jti",
    "client_id",
    "scope",
    "authorization_details",
    "cnf",
)

validate_mint_claim_shape(::Type{Dict{String,Any}}, ::Dict{String,Any}) = nothing
@generated function validate_mint_claim_shape(::Type{C}, claims::Dict{String,Any}) where {C}
    if !(C isa DataType && isconcretetype(C) && isstructtype(C))
        return :(throw(ArgumentError("access-token claims type $C must be a concrete struct")))
    end
    fields = Set(String.(fieldnames(C)))
    checks = Any[]
    for claim in REGISTERED_ACCESS_TOKEN_CLAIMS
        claim in fields && continue
        message = "access-token claims type $C has no field :$claim; minting would drop the $claim claim"
        push!(checks, :(haskey(claims, $claim) && throw(ArgumentError($message))))
    end
    return Expr(:block, checks..., :(return nothing))
end

# Read one claim from a stored claims value: a dict lookup, or a field of a
# custom claims struct (`nothing` when the struct has no such field).
claimget(claims::AbstractDict, name::String) = get(claims, name, nothing)
function claimget(claims::T, name::String) where {T}
    sym = Symbol(name)
    return hasfield(T, sym) ? getfield(claims, sym) : nothing
end

"""
    AccessTokenStore

An `AbstractStores.AbstractStore` containing [`AccessTokenRecord`](@ref) values.
OAuth owns the value type and token lifecycle. The application chooses the
storage backend.

Records are always written with an expiry derived from the token's `exp`, so the
store must report `AbstractStores.supportsttl(store) == true`;
[`TokenEndpointConfig`](@ref) checks that when you hand it a `token_store`.

Expired records are never returned, but a store that does not expire entries
natively — `MemoryStore`, `FileStore` — only reclaims one when it is read. Call
`AbstractStores.sweep!` periodically on a long-lived store.
"""
const AccessTokenStore = AbstractStore{<:AccessTokenRecord}

"""
    InMemoryTokenStore()

The default process-local [`AccessTokenStore`](@ref). It is an
`AbstractStores.MemoryStore`, so it supports expiry and atomic updates within one
process.
"""
const InMemoryTokenStore = MemoryStore{AccessTokenRecord}

"""
    IssuedAccessToken

Internal record returned by [`issue_access_token`](@ref) that includes the
serialized token plus the claims used to create it.
"""
struct IssuedAccessToken
    token::String
    claims::Dict{String,Any}
    scope::Vector{String}
    issued_at::DateTime
    expires_at::DateTime
    client_id::Union{String,Nothing}
    subject::Union{String,Nothing}
    confirmation_jkt::Union{String,Nothing}
end

Base.show(io::IO, x::IssuedAccessToken) = show_redacted(io, x,
    (:claims, :scope, :issued_at, :expires_at, :client_id, :subject, :confirmation_jkt))

function token_audience(issuer::JWTAccessTokenIssuer, audience)
    aud = audience === nothing ? issuer.audience : normalize_string_vector(audience)
    return length(aud) == 1 ? aud[1] : aud
end

"""
    issue_access_token(issuer; subject=nothing, client_id=nothing, scope=[], authorization_details=nothing, extra_claims=Dict(), audience=nothing, now=Dates.now(UTC), store=nothing, confirmation=nothing, confirmation_jkt=nothing) -> IssuedAccessToken

Signs a JWT access token using the supplied [`JWTAccessTokenIssuer`](@ref)
and optionally records it in an [`AccessTokenStore`](@ref) for later
introspection or revocation checks.  Set `confirmation` / `confirmation_jkt`
to embed DPoP confirmation claims.
"""
function issue_access_token(issuer::JWTAccessTokenIssuer; subject=nothing, client_id=nothing, scope=String[], authorization_details=nothing, extra_claims=Dict{String,Any}(), audience=nothing, now::DateTime=Dates.now(UTC), store::Union{Nothing,AccessTokenStore}=nothing, confirmation=nothing, confirmation_jkt=nothing)
    expires_at = now + Dates.Second(issuer.expires_in)
    # Build the heterogeneous dictionary one entry at a time. The vararg Pair
    # constructor iterates through `Pair` values whose second field is `Any`,
    # which leaves a dynamic `setindex!` call in trim-compiled applications.
    claims = Dict{String,Any}()
    claims["iss"] = issuer.issuer
    claims["aud"] = token_audience(issuer, audience)
    claims["exp"] = datetime_to_unix(expires_at)
    claims["iat"] = datetime_to_unix(now)
    subject !== nothing && (claims["sub"] = String(subject))
    client_id !== nothing && (claims["client_id"] = String(client_id))
    !isempty(scope) && (claims["scope"] = join(String.(scope), ' '))
    authorization_details !== nothing && (claims["authorization_details"] = authorization_details)
    for (k, v) in extra_claims
        claims[String(k)] = v
    end
    claims["jti"] = random_state()
    cnf_claim = nothing
    if confirmation !== nothing
        cnf_claim = Dict{String,Any}()
        for (k, v) in confirmation
            cnf_claim[String(k)] = v
        end
    end
    if confirmation_jkt !== nothing
        cnf_claim = cnf_claim === nothing ? Dict{String,Any}() : cnf_claim
        cnf_claim["jkt"] = String(confirmation_jkt)
    end
    cnf_thumbprint = nothing
    if cnf_claim !== nothing
        claims["cnf"] = cnf_claim
        value = get(cnf_claim, "jkt", nothing)
        cnf_thumbprint = value isa AbstractString ? String(value) : nothing
    end
    header = JOSEHeader(; alg=jose_alg_name(issuer.alg), kid=issuer.kid)
    # Sign the claims in the store's declared shape when there is one, so the
    # JSON written into the token is a typed struct write rather than a
    # Dict{String,Any} walk (the same shape the record persists).
    signed_claims = if store === nothing
        claims
    else
        C = claimstype(store)
        validate_mint_claim_shape(C, claims)
        storedclaims(C, claims)
    end
    token = build_jws_compact(header, signed_claims, issuer.signer, issuer.alg)
    issued = IssuedAccessToken(token, claims, normalize_string_vector(scope), now, expires_at, client_id === nothing ? nothing : String(client_id), subject === nothing ? nothing : String(subject), cnf_thumbprint)
    store === nothing || store_access_token!(store, issued; now)
    return issued
end

function ensure_public_jwk!(issuer::JWTAccessTokenIssuer)
    issuer.public_jwk === nothing && error("JWT access token issuer is missing a public JWK")
    return issuer.public_jwk
end

"""
    public_jwk(issuer::JWTAccessTokenIssuer) -> Dict{String,Any}

Returns (and memoizes) the public JWK derived from the issuer’s private key
so you can publish it via [`register_jwks_endpoint!`](@ref).
"""
public_jwk(issuer::JWTAccessTokenIssuer) = ensure_public_jwk!(issuer)

token_alg_string(alg::Symbol) = alg == :EDDSA ? "EdDSA" : String(alg)

function derive_signing_jwk(private_key, signer::RSASigner, alg::Symbol, kid::Union{String,Nothing})
    # from the key handle, so a pre-built signer (no PEM at hand) works too
    modulus, exponent = rsa_public_components(signer)
    jwk = Dict(
        "kty" => "RSA",
        "n" => base64urlencode(modulus),
        "e" => base64urlencode(exponent),
        "alg" => token_alg_string(alg),
        "use" => "sig",
    )
    kid !== nothing && (jwk["kid"] = kid)
    return jwk
end

function derive_signing_jwk(_private_key, signer::ECSigner, alg::Symbol, kid::Union{String,Nothing})
    x, y = ecc_public_coordinates(signer)
    jwk = Dict(
        "kty" => "EC",
        "crv" => signer.curve == :P256 ? "P-256" : "P-384",
        "x" => base64urlencode(x),
        "y" => base64urlencode(y),
        "alg" => token_alg_string(alg),
        "use" => "sig",
    )
    kid !== nothing && (jwk["kid"] = kid)
    return jwk
end

function derive_signing_jwk(_private_key, signer::EdDSASigner, alg::Symbol, kid::Union{String,Nothing})
    jwk = Dict(
        "kty" => "OKP",
        "crv" => "Ed25519",
        "x" => base64urlencode(signer.public),
        "alg" => token_alg_string(alg),
        "use" => "sig",
    )
    kid !== nothing && (jwk["kid"] = kid)
    return jwk
end

"""
    DPoPReplayCache

Tracks DPoP JWT IDs for [`protected_resource_middleware`](@ref) until their
accepted proof lifetimes end. Thread-safe within one process via a
`ReentrantLock`; separate processes do not share replay state.
"""
mutable struct DPoPReplayCache
    lock::ReentrantLock
    entries::Dict{String,DateTime} # Internal storage: inclusive expiry times.
    window::Dates.Second
    prune_at::Int # entry count at which the next expiry scan runs
end

# Expired IDs are scanned out once the cache doubles (and holds at least this many),
# so each recorded proof costs O(1) amortized instead of a scan of every stored ID.
const DPOP_REPLAY_PRUNE_MIN = 1024

"""
    DPoPReplayCache(; window_seconds=300)

Creates a replay cache with a minimum retention of `window_seconds` after
first acceptance. The protected-resource verifier retains each ID longer when
needed to cover the proof's accepted lifetime, including future issue times
allowed by clock skew.
"""
function DPoPReplayCache(; window_seconds::Integer=300)
    window_seconds > 0 || throw(ArgumentError("window_seconds must be positive"))
    return DPoPReplayCache(ReentrantLock(), Dict{String,DateTime}(), Dates.Second(window_seconds), DPOP_REPLAY_PRUNE_MIN)
end

function cleanup_replay_cache!(cache::DPoPReplayCache, now::DateTime)
    expired = String[]
    for (jti, expires_at) in cache.entries
        expires_at < now && push!(expired, jti)
    end
    for jti in expired
        delete!(cache.entries, jti)
    end
end

function record_dpop_proof!(cache::DPoPReplayCache, jti::AbstractString, now::DateTime, proof_expires_at::DateTime=now)
    lock(cache.lock) do
        key = String(jti)
        # an entry past its expiry no longer counts, whether or not a scan removed it yet
        expires_at = get(cache.entries, key, nothing)
        expires_at !== nothing && expires_at >= now && return false
        if length(cache.entries) >= cache.prune_at
            cleanup_replay_cache!(cache, now)
            cache.prune_at = max(2 * length(cache.entries), DPOP_REPLAY_PRUNE_MIN)
        end
        cache.entries[key] = max(now + cache.window, proof_expires_at)
        return true
    end
end

state_key(secret::AbstractString) = bytes2hex(SHA.sha256(codeunits(String(secret))))

function put_until!(store::AbstractStore, key::AbstractString, value,
                    expires_at::DateTime, now::DateTime)
    ttl = expires_at - now
    if ttl <= Dates.Millisecond(0)
        delete!(store, key)
    else
        put!(store, key, value; ttl)
    end
    return value
end

# A typed view can share a parent whose element type is `Any`. Narrow values at
# the OAuth boundary so callers and trim compilation still see the record type
# promised by `AbstractStore{T}`.
function typed_store_get(store::AbstractStore{T}, key::AbstractString) where {T}
    value = get(store, key, nothing)
    value === nothing && return nothing
    return value::T
end

function typed_store_modify!(
    f,
    store::AbstractStore{T},
    key::AbstractString;
    ttl=nothing,
) where {T}
    value = AbstractStores.modify!(store, key; ttl) do raw
        old = raw === nothing ? nothing : raw::T
        new = f(old)
        new === nothing && return nothing
        return new::T
    end
    value === nothing && return nothing
    return value::T
end

"""
    store_access_token!(store::AccessTokenStore, issued::IssuedAccessToken; now=Dates.now(UTC))

Persists an issued token into the backing store so later introspection or
revocation checks can find it. The store TTL removes it after `expires_at`.

The token is SHA-256 hashed before it becomes a store key. This keeps bearer
credentials out of filenames and database indexes, and it keeps long JWTs below
filesystem filename limits.
"""
function store_access_token!(store::AccessTokenStore, issued::IssuedAccessToken;
                             now::DateTime=Dates.now(UTC))
    C = claimstype(store)
    record = AccessTokenRecord{C}(
        issued.token,
        copy(issued.scope),
        issued.issued_at,
        issued.expires_at,
        issued.client_id,
        issued.subject,
        storedclaims(C, Dict{String,Any}(issued.claims)),
        false,
        issued.confirmation_jkt,
    )
    return put_until!(store, state_key(issued.token), record, issued.expires_at, now)
end

"""
    lookup_access_token(store::AccessTokenStore, token::AbstractString) -> Union{AccessTokenRecord,Nothing}

Fetches a previously stored token record or returns `nothing` if the token
is unknown (or revoked).
"""
lookup_access_token(store::AccessTokenStore, token::AbstractString) =
    typed_store_get(store, state_key(token))

"""
    revoke_access_token!(store::AccessTokenStore, token::AbstractString)

Atomically removes a token record. Future introspection attempts then consider
it invalid.

Deleting the record also preserves its bounded lifecycle. Rewriting a revoked
record without its original TTL would leave a permanent tombstone in backends
that implement expiry.
"""
revoke_access_token!(store::AccessTokenStore, token::AbstractString) =
    pop!(store, state_key(token), nothing) !== nothing

"""
    AuthorizationCodeRecord

Everything needed to validate one authorization code.
"""
struct AuthorizationCodeRecord
    code::String
    client_id::String
    redirect_uri::String
    scope::Vector{String}
    subject::Union{String,Nothing}
    code_challenge::Union{String,Nothing}
    code_challenge_method::Union{String,Nothing}
    issued_at::DateTime
    expires_at::DateTime
    authorization_details::Union{Nothing,Any}
    resource::Vector{String}
    extra_claims::Dict{String,Any}
end

Base.show(io::IO, x::AuthorizationCodeRecord) = show_redacted(io, x,
    (:client_id, :redirect_uri, :scope, :subject, :code_challenge, :code_challenge_method, :issued_at, :expires_at,
     :authorization_details, :resource, :extra_claims))

"""
    AuthorizationCodeStore

An `AbstractStores.AbstractStore` containing [`AuthorizationCodeRecord`](@ref)
values.

RFC 6749 §4.1.2 requires an authorization code to be usable exactly once, and
codes are stored with a TTL, so the store must report both
`AbstractStores.isatomic(store) == true` and
`AbstractStores.supportsttl(store) == true`. Both
[`AuthorizationEndpointConfig`](@ref) and [`TokenEndpointConfig`](@ref) reject a
store that does not.
"""
const AuthorizationCodeStore = AbstractStore{AuthorizationCodeRecord}

"""The default process-local [`AuthorizationCodeStore`](@ref)."""
const InMemoryAuthorizationCodeStore = MemoryStore{AuthorizationCodeRecord}

"""
    store_authorization_code!(store::AuthorizationCodeStore, record; now=Dates.now(UTC))

Persists an authorization code until it is redeemed or expires. The code is
hashed before it becomes a store key.
"""
store_authorization_code!(store::AuthorizationCodeStore,
                          record::AuthorizationCodeRecord;
                          now::DateTime=Dates.now(UTC)) =
    put_until!(store, state_key(record.code), record, record.expires_at, now)

"""
    consume_authorization_code!(store::AuthorizationCodeStore, code) -> Union{AuthorizationCodeRecord,Nothing}

Atomically removes the specified code and returns its record so grant
handlers can mint tokens.
"""
consume_authorization_code!(store::AuthorizationCodeStore,
                            code::AbstractString) =
    pop!(store, state_key(code), nothing)

"""
    AuthorizationRequestContext

Data passed to your `consent_handler` inside `build_authorization_endpoint`.
Contains the client’s requested redirect URI, scope, PKCE challenge, and
raw request params.
"""
Base.@kwdef struct AuthorizationRequestContext
    client_id::String
    redirect_uri::String
    scope::Vector{String}
    state::Union{String,Nothing}
    code_challenge::Union{String,Nothing}
    code_challenge_method::Union{String,Nothing}
    resource::Vector{String}
    authorization_details::Union{Nothing,Any}
    response_type::String
    params::Dict{String,String}
end

"""
    AuthorizationGrantDecision

Return value from your consent handler that indicates whether the user
granted the request and which scopes/resources were approved.
"""
Base.@kwdef struct AuthorizationGrantDecision
    approved::Bool = true
    subject::Union{String,Nothing} = nothing
    scope::Vector{String} = String[]
    resource::Vector{String} = String[]
    authorization_details::Union{Nothing,Any} = nothing
    extra_params::Dict{String,String} = Dict{String,String}()
    extra_claims::Dict{String,Any} = Dict{String,Any}()
    error::Union{String,Nothing} = nothing
    error_description::Union{String,Nothing} = nothing
end

"""
    grant_authorization(subject; scope=String[], resource=String[], authorization_details=nothing, extra_params=Dict(), extra_claims=Dict()) -> AuthorizationGrantDecision

Helper to build the affirmative variant of [`AuthorizationGrantDecision`](@ref).
"""
function grant_authorization(subject::Union{String,Nothing}; scope=String[], resource=String[], authorization_details=nothing, extra_params=Dict{String,String}(), extra_claims=Dict{String,Any}())
    return AuthorizationGrantDecision(
        approved = true,
        subject = subject === nothing ? nothing : String(subject),
        scope = [String(s) for s in scope],
        resource = [String(r) for r in resource],
        authorization_details = authorization_details,
        extra_params = Dict{String,String}(extra_params),
        extra_claims = Dict{String,Any}(extra_claims),
    )
end

"""
    deny_authorization(; error=\"access_denied\", description=nothing) -> AuthorizationGrantDecision

Convenience constructor for negative decisions with an OAuth error payload.
"""
function deny_authorization(; error::AbstractString="access_denied", description=nothing)
    return AuthorizationGrantDecision(
        approved = false,
        error = String(error),
        error_description = description === nothing ? nothing : String(description),
    )
end

"""
    AuthorizationEndpointConfig

Aggregates everything the built-in authorization endpoint needs: a store,
redirect URI resolver, consent handler, and code TTL.
"""
struct AuthorizationEndpointConfig{S<:AuthorizationCodeStore,R<:Function,C<:Function}
    code_store::S
    redirect_uri_resolver::R
    consent_handler::C
    code_ttl::Dates.Second
    require_pkce::Bool
    allowed_code_challenge_methods::Set{String}
end

# the resolver and consent handler are closures, which print the values they capture
Base.show(io::IO, x::AuthorizationEndpointConfig) = show_redacted(io, x,
    (:code_store, :code_ttl, :require_pkce, :allowed_code_challenge_methods))

"""
    AuthorizationEndpointConfig(; code_store, redirect_uri_resolver, consent_handler, code_ttl_seconds=600, require_pkce=true, allowed_code_challenge_methods=["S256"])

Validates inputs and returns a ready-to-use configuration for
[`build_authorization_endpoint`](@ref).

By default the endpoint requires PKCE and accepts only the `S256` challenge method,
per the OAuth 2.0 Security BCP (RFC 9700) and OAuth 2.1. Set `require_pkce=false` to
admit requests without a `code_challenge`, or add `"plain"` to
`allowed_code_challenge_methods`, only when you must support legacy clients—`plain`
offers no protection against code interception on the redirect leg.
"""
function AuthorizationEndpointConfig(; code_store, redirect_uri_resolver, consent_handler, code_ttl_seconds::Integer=600, require_pkce::Bool=true, allowed_code_challenge_methods=["S256"])
    code_store isa AuthorizationCodeStore || throw(ArgumentError("code_store must implement AuthorizationCodeStore"))
    # single-use redemption needs a real compare-and-swap, and codes must expire
    AbstractStores.checkstore(code_store; atomic=true, ttl=true)
    redirect_uri_resolver isa Function || throw(ArgumentError("redirect_uri_resolver must be callable"))
    consent_handler isa Function || throw(ArgumentError("consent_handler must be callable"))
    code_ttl_seconds > 0 || throw(ArgumentError("code_ttl_seconds must be positive"))
    methods = Set(uppercase(String(m)) for m in allowed_code_challenge_methods)
    isempty(methods) && throw(ArgumentError("allowed_code_challenge_methods must not be empty"))
    unsupported = setdiff(methods, Set(["S256", "PLAIN"]))
    isempty(unsupported) || throw(ArgumentError("Unsupported code_challenge_method(s): $(join(sort(collect(unsupported)), ", "))"))
    return AuthorizationEndpointConfig(code_store, redirect_uri_resolver, consent_handler, Dates.Second(code_ttl_seconds), require_pkce, methods)
end

"""
    TokenEndpointClient

Represents the authenticated client hitting your token endpoint.  Contains
its `client_id` and whether it’s a public client.
"""
struct TokenEndpointClient
    client_id::String
    public::Bool
end

"""Normalizes inputs before building a `TokenEndpointClient`."""
TokenEndpointClient(client_id::AbstractString; public::Bool=false) = TokenEndpointClient(String(client_id), Bool(public))

"""
    RefreshTokenGrantRecord

Everything the token endpoint needs to honour a refresh token: the client it was
issued to, the authenticated subject, and the scope/resource/claims of the
original grant.
"""
struct RefreshTokenGrantRecord
    token::String
    client_id::String
    subject::Union{String,Nothing}
    scope::Vector{String}
    resource::Vector{String}
    authorization_details::Union{Nothing,Any}
    extra_claims::Dict{String,Any}
    issued_at::DateTime
    expires_at::Union{DateTime,Nothing}
end

Base.show(io::IO, x::RefreshTokenGrantRecord) = show_redacted(io, x,
    (:client_id, :subject, :scope, :resource, :authorization_details, :extra_claims, :issued_at, :expires_at))

"""
    RefreshTokenGrantStore

An `AbstractStores.AbstractStore` containing server-side
[`RefreshTokenGrantRecord`](@ref) values. This is the authorization-server
counterpart to the client-side [`RefreshTokenStore`](@ref).

Refresh tokens are rotated by consuming them, so the store must report
`AbstractStores.isatomic(store) == true`; it must additionally support TTL when
`refresh_token_ttl_seconds` is set. [`TokenEndpointConfig`](@ref) checks both.
"""
const RefreshTokenGrantStore = AbstractStore{RefreshTokenGrantRecord}

"""The default process-local [`RefreshTokenGrantStore`](@ref)."""
const InMemoryRefreshTokenGrantStore = MemoryStore{RefreshTokenGrantRecord}

"""
    store_refresh_token_grant!(store, record; now=Dates.now(UTC))

Persists a refresh-token grant. The token is hashed before it becomes a store
key. A finite `expires_at` becomes the store TTL.
"""
function store_refresh_token_grant!(store::RefreshTokenGrantStore,
                                    record::RefreshTokenGrantRecord;
                                    now::DateTime=Dates.now(UTC))
    key = state_key(record.token)
    if record.expires_at === nothing
        put!(store, key, record)
        return record
    end
    return put_until!(store, key, record, record.expires_at, now)
end

"""
    consume_refresh_token_grant!(store, token) -> Union{RefreshTokenGrantRecord,Nothing}

Atomically removes and returns a refresh token grant.  Removal is what makes
refresh token rotation work: a token that has already been redeemed is no longer
present, so replaying it fails.
"""
consume_refresh_token_grant!(store::RefreshTokenGrantStore,
                             token::AbstractString) =
    pop!(store, state_key(token), nothing)

"""
    lookup_refresh_token_grant(store, token) -> Union{RefreshTokenGrantRecord,Nothing}

Returns a refresh token grant without consuming it.
"""
lookup_refresh_token_grant(store::RefreshTokenGrantStore,
                           token::AbstractString) =
    typed_store_get(store, state_key(token))

"""
    AuthorizationServerStores

A concrete bundle of the three logical stores used by an OAuth authorization
server. The stores may be typed views over one shared backend or independent
stores chosen for their different persistence and atomicity requirements.
"""
struct AuthorizationServerStores{
    A<:AccessTokenStore,
    C<:AuthorizationCodeStore,
    R<:RefreshTokenGrantStore,
}
    access_tokens::A
    authorization_codes::C
    refresh_grants::R
end

"""
    AuthorizationServerStores(backend)

Create typed, prefixed access-token, authorization-code, and refresh-grant
stores over one generic backend.

The backend must be wide enough to hold all three OAuth record types and must
return stored values without changing their types. Use the keyword constructor
with three independently typed stores when the backend codec cannot provide
that guarantee.
"""
function AuthorizationServerStores(backend::AbstractStore; claims::Type=Dict{String,Any})
    for T in (AccessTokenRecord{claims}, AuthorizationCodeRecord, RefreshTokenGrantRecord)
        eltype(backend) >: T || throw(ArgumentError(
            "AuthorizationServerStores needs a backend whose eltype can hold $T; " *
            "got $(typeof(backend)) with eltype $(eltype(backend)). Pass a store " *
            "parameterized on `Any`, or build one typed store per record type."))
    end
    return AuthorizationServerStores(
        PrefixedStore{AccessTokenRecord{claims}}(backend, "oauth/access/"),
        PrefixedStore{AuthorizationCodeRecord}(backend, "oauth/code/"),
        PrefixedStore{RefreshTokenGrantRecord}(backend, "oauth/refresh/"),
    )
end

function AuthorizationServerStores(;
    access_tokens,
    authorization_codes,
    refresh_grants,
)
    access_tokens isa AccessTokenStore ||
        throw(ArgumentError("access_tokens must implement AccessTokenStore"))
    authorization_codes isa AuthorizationCodeStore ||
        throw(ArgumentError("authorization_codes must implement AuthorizationCodeStore"))
    refresh_grants isa RefreshTokenGrantStore ||
        throw(ArgumentError("refresh_grants must implement RefreshTokenGrantStore"))
    return AuthorizationServerStores(
        access_tokens,
        authorization_codes,
        refresh_grants,
    )
end

function AuthorizationEndpointConfig(
    stores::AuthorizationServerStores;
    redirect_uri_resolver,
    consent_handler,
    code_ttl_seconds::Integer=600,
    require_pkce::Bool=true,
    allowed_code_challenge_methods=["S256"],
)
    return AuthorizationEndpointConfig(;
        code_store=stores.authorization_codes,
        redirect_uri_resolver,
        consent_handler,
        code_ttl_seconds,
        require_pkce,
        allowed_code_challenge_methods,
    )
end

"""
    authorization_server_stores(backend) -> (; access_tokens, authorization_codes, refresh_grants)

Create namespaced access-token, authorization-code, and refresh-grant stores
over one backend. The backend may therefore be shared with application state
without key collisions.

`backend` must be wide enough to hold all three record types — in practice an
`AbstractStore{Any}` — and it must hand values back unchanged. `MemoryStore`
qualifies, as does any serializing store using the default `SerializedCodec`.
A portable codec such as `JSONCodec` decodes at the *backend's* `eltype`, so
records would come back as `Dict{String,Any}`; with such a codec give each kind
of state its own concretely typed store (`FileStore{AccessTokenRecord}(...)` and
friends) instead of calling this.

The authorization-code store must additionally be atomic and TTL-capable — see
[`AuthorizationEndpointConfig`](@ref). `FileStore` has no cross-process
compare-and-swap, so it is rejected for authorization codes; it remains fine for
access-token state in a single service process.
"""
function authorization_server_stores(backend::AbstractStore; claims::Type=Dict{String,Any})
    for T in (AccessTokenRecord{claims}, AuthorizationCodeRecord, RefreshTokenGrantRecord)
        eltype(backend) >: T || throw(ArgumentError(
            "authorization_server_stores needs a backend whose eltype can hold $T; " *
            "got $(typeof(backend)) with eltype $(eltype(backend)). Pass a store " *
            "parameterized on `Any`, or build one typed store per record type."))
    end
    return (
        access_tokens=PrefixedStore{AccessTokenRecord{claims}}(
            backend,
            "oauth/access/",
        ),
        authorization_codes=PrefixedStore{AuthorizationCodeRecord}(
            backend,
            "oauth/code/",
        ),
        refresh_grants=PrefixedStore{RefreshTokenGrantRecord}(
            backend,
            "oauth/refresh/",
        ),
    )
end

const REFRESH_TOKEN_FAMILY_PREFIX = "oauth-rt1"

"""
    TokenService

Combines a [`JWTAccessTokenIssuer`](@ref) with the typed stores used to issue,
look up, revoke, and refresh access tokens. Refresh tokens minted by this
service rotate within one stored token family so replaying an older generation
revokes the active family.
"""
struct TokenService{
    I<:JWTAccessTokenIssuer,
    A<:AccessTokenStore,
    R<:RefreshTokenGrantStore,
}
    issuer::I
    access_tokens::A
    refresh_grants::R
    refresh_token_ttl::Union{Dates.Second,Nothing}
end

"""
    TokenService(; issuer, access_tokens, refresh_grants,
                 refresh_token_ttl_seconds=nothing)

Create a token service and validate the guarantees required from its stores.
Access-token records require TTL support. Refresh-token rotation requires
atomic modification and additionally requires TTL support when a finite
refresh-token lifetime is configured.
"""
function TokenService(;
    issuer,
    access_tokens,
    refresh_grants,
    refresh_token_ttl_seconds::Union{Integer,Nothing}=nothing,
)
    issuer isa JWTAccessTokenIssuer ||
        throw(ArgumentError("issuer must be a JWTAccessTokenIssuer"))
    access_tokens isa AccessTokenStore ||
        throw(ArgumentError("access_tokens must implement AccessTokenStore"))
    refresh_grants isa RefreshTokenGrantStore ||
        throw(ArgumentError("refresh_grants must implement RefreshTokenGrantStore"))
    ttl = refresh_token_ttl_seconds === nothing ?
        nothing : Dates.Second(Int(refresh_token_ttl_seconds))
    ttl !== nothing && Dates.value(ttl) <= 0 &&
        throw(ArgumentError("refresh_token_ttl_seconds must be positive"))
    AbstractStores.checkstore(access_tokens; ttl=true)
    AbstractStores.checkstore(
        refresh_grants;
        atomic=true,
        ttl=(ttl !== nothing),
    )
    return TokenService(issuer, access_tokens, refresh_grants, ttl)
end

TokenService(
    stores::AuthorizationServerStores;
    issuer,
    refresh_token_ttl_seconds::Union{Integer,Nothing}=nothing,
) = TokenService(;
    issuer,
    access_tokens=stores.access_tokens,
    refresh_grants=stores.refresh_grants,
    refresh_token_ttl_seconds,
)

"""
    IssuedTokenPair

The access token and rotating refresh-token grant returned by
[`issue_token_pair!`](@ref) and [`refresh_token_pair!`](@ref).
"""
struct IssuedTokenPair
    access_token::IssuedAccessToken
    refresh_token::String
    refresh_grant::RefreshTokenGrantRecord
end

Base.show(io::IO, x::IssuedTokenPair) = show_redacted(io, x, (:access_token, :refresh_grant))

function issue_access_token(
    service::TokenService;
    subject=nothing,
    client_id=nothing,
    scope=String[],
    authorization_details=nothing,
    extra_claims=Dict{String,Any}(),
    audience=nothing,
    now::DateTime=Dates.now(UTC),
    confirmation=nothing,
    confirmation_jkt=nothing,
)
    return issue_access_token(
        service.issuer;
        subject,
        client_id,
        scope,
        authorization_details,
        extra_claims,
        audience,
        now,
        store=service.access_tokens,
        confirmation,
        confirmation_jkt,
    )
end

function _new_refresh_family_token(family_id::Union{String,Nothing}=nothing)
    family = family_id === nothing ? random_state(bytes=32) : family_id
    secret = random_state(bytes=32)
    return "$(REFRESH_TOKEN_FAMILY_PREFIX).$(family).$(secret)", family
end

function _parse_refresh_family_token(token::AbstractString)
    parts = split(String(token), '.'; limit=3)
    length(parts) == 3 || return nothing
    parts[1] == REFRESH_TOKEN_FAMILY_PREFIX || return nothing
    isempty(parts[2]) && return nothing
    isempty(parts[3]) && return nothing
    return (family_id=String(parts[2]), secret=String(parts[3]))
end

_refresh_family_key(family_id::AbstractString) = state_key(family_id)

function _refresh_expiry(service::TokenService, now::DateTime)
    return service.refresh_token_ttl === nothing ?
        nothing : now + service.refresh_token_ttl
end

function _store_refresh_family!(
    service::TokenService,
    family_id::String,
    record::RefreshTokenGrantRecord;
    now::DateTime,
)
    key = _refresh_family_key(family_id)
    if record.expires_at === nothing
        put!(service.refresh_grants, key, record)
    else
        put_until!(
            service.refresh_grants,
            key,
            record,
            record.expires_at,
            now,
        )
    end
    return record
end

"""
    issue_token_pair!(service; client_id, subject=nothing, scope=[],
                      resource=[], authorization_details=nothing,
                      extra_claims=Dict(), audience=nothing,
                      now=Dates.now(UTC)) -> IssuedTokenPair

Issue and persist an access token plus a rotating refresh token. `client_id` is
required because every refresh grant is bound to the client that received it.
"""
function issue_token_pair!(
    service::TokenService;
    client_id::AbstractString,
    subject=nothing,
    scope=String[],
    resource=String[],
    authorization_details=nothing,
    extra_claims=Dict{String,Any}(),
    audience=nothing,
    now::DateTime=Dates.now(UTC),
)
    client = String(client_id)
    isempty(client) && throw(ArgumentError("client_id must not be empty"))
    granted_scope = normalize_string_vector(scope)
    granted_resource = normalize_string_vector(resource)
    refresh_token, family_id = _new_refresh_family_token()
    refresh_grant = RefreshTokenGrantRecord(
        refresh_token,
        client,
        subject === nothing ? nothing : String(subject),
        granted_scope,
        granted_resource,
        authorization_details,
        Dict{String,Any}(extra_claims),
        now,
        _refresh_expiry(service, now),
    )
    access_token = issue_access_token(
        service;
        subject,
        client_id=client,
        scope=granted_scope,
        authorization_details,
        extra_claims,
        audience,
        now,
    )
    try
        _store_refresh_family!(service, family_id, refresh_grant; now)
    catch
        revoke_access_token!(service.access_tokens, access_token.token)
        rethrow()
    end
    return IssuedTokenPair(access_token, refresh_token, refresh_grant)
end

function lookup_access_token(service::TokenService, token::AbstractString)
    return lookup_access_token(service.access_tokens, token)
end

function lookup_refresh_token_grant(
    service::TokenService,
    token::AbstractString,
)
    parsed = _parse_refresh_family_token(token)
    parsed === nothing && return nothing
    record = typed_store_get(
        service.refresh_grants,
        _refresh_family_key(parsed.family_id),
    )
    record === nothing && return nothing
    return secure_compare(record.token, String(token)) ? record : nothing
end

function _rotate_refresh_family!(
    service::TokenService,
    refresh_token::AbstractString,
    client_id::AbstractString,
    scope,
    now::DateTime,
)
    token = String(refresh_token)
    parsed = _parse_refresh_family_token(token)
    parsed === nothing && throw(OAuthError(:invalid_grant, "invalid refresh token"))
    key = _refresh_family_key(parsed.family_id)
    current = typed_store_get(service.refresh_grants, key)
    current === nothing && throw(OAuthError(
        :invalid_grant,
        "refresh token is invalid or has already been used",
    ))

    client = String(client_id)
    current.client_id == client || throw(OAuthError(
        :invalid_grant,
        "refresh token was issued to a different client",
    ))
    granted_scope = if scope === nothing
        copy(current.scope)
    else
        requested = normalize_string_vector(scope)
        extra = [item for item in requested if !(item in current.scope)]
        isempty(extra) || throw(OAuthError(
            :invalid_scope,
            "requested scope exceeds the original grant: $(join(sort(extra), ", "))",
        ))
        requested
    end

    successor_token, _ = _new_refresh_family_token(parsed.family_id)
    outcome = Ref(:missing)
    successor = Ref{Union{RefreshTokenGrantRecord,Nothing}}(nothing)
    remaining_ttl = current.expires_at === nothing ?
        nothing : current.expires_at - now
    if remaining_ttl !== nothing && remaining_ttl <= Dates.Millisecond(0)
        remaining_ttl = nothing
    end
    typed_store_modify!(
        service.refresh_grants,
        key;
        ttl=remaining_ttl,
    ) do stored
        if stored === nothing
            outcome[] = :missing
            return nothing
        elseif stored.client_id != client
            outcome[] = :wrong_client
            return stored
        elseif stored.expires_at !== nothing && stored.expires_at <= now
            outcome[] = :expired
            return nothing
        elseif !secure_compare(stored.token, token)
            outcome[] = :replayed
            return nothing
        end
        next_record = RefreshTokenGrantRecord(
            successor_token,
            stored.client_id,
            stored.subject,
            copy(stored.scope),
            copy(stored.resource),
            stored.authorization_details,
            Dict{String,Any}(stored.extra_claims),
            now,
            stored.expires_at,
        )
        successor[] = next_record
        outcome[] = :rotated
        return next_record
    end

    outcome[] == :rotated || throw(OAuthError(
        :invalid_grant,
        outcome[] == :wrong_client ?
            "refresh token was issued to a different client" :
        outcome[] == :expired ?
            "refresh token expired" :
            "refresh token is invalid or has already been used",
    ))
    return (
        successor_token,
        something(successor[]),
        granted_scope,
        key,
    )
end

"""
    refresh_token_pair!(service, refresh_token; client_id, scope=nothing,
                        extra_claims=Dict(), audience=nothing,
                        now=Dates.now(UTC)) -> IssuedTokenPair

Atomically rotate a refresh token and issue a new access token. Replaying an
older token generation revokes the active token family. A requested scope may
narrow, but never widen, the original grant. If access-token issuance fails
after rotation, the service revokes the refresh family so it cannot return a
partially issued token pair.
"""
function refresh_token_pair!(
    service::TokenService,
    refresh_token::AbstractString;
    client_id::AbstractString,
    scope=nothing,
    extra_claims=Dict{String,Any}(),
    audience=nothing,
    now::DateTime=Dates.now(UTC),
)
    successor_token, refresh_grant, granted_scope, key =
        _rotate_refresh_family!(service, refresh_token, client_id, scope, now)
    access_claims = Dict{String,Any}(refresh_grant.extra_claims)
    for (claim, value) in extra_claims
        access_claims[String(claim)] = value
    end
    access_token = try
        issue_access_token(
            service;
            subject=refresh_grant.subject,
            client_id=refresh_grant.client_id,
            scope=granted_scope,
            authorization_details=refresh_grant.authorization_details,
            extra_claims=access_claims,
            audience,
            now,
        )
    catch
        delete!(service.refresh_grants, key)
        rethrow()
    end
    return IssuedTokenPair(access_token, successor_token, refresh_grant)
end

"""Revoke the complete refresh-token family containing `token`."""
function revoke_refresh_token_grant!(
    service::TokenService,
    token::AbstractString,
)
    parsed = _parse_refresh_family_token(token)
    parsed === nothing && return false
    return pop!(
        service.refresh_grants,
        _refresh_family_key(parsed.family_id),
        nothing,
    ) !== nothing
end

revoke_access_token!(service::TokenService, token::AbstractString) =
    revoke_access_token!(service.access_tokens, token)

const SUPPORTED_TOKEN_ENDPOINT_GRANT_TYPES = Set(["authorization_code", "refresh_token"])

"""
    TokenEndpointConfig

Holds everything the built-in token endpoint needs: the authorization code
store, token issuer, client authenticator, refresh token generator, extra
claims callback, optional persistent token store, allowed grant types, and an
optional [`TokenService`](@ref) for family-aware refresh-token rotation.
"""
struct TokenEndpointConfig{S<:AuthorizationCodeStore,I<:JWTAccessTokenIssuer,C<:Function,R<:Function,E<:Function}
    code_store::S
    token_issuer::I
    client_authenticator::C
    refresh_token_generator::R
    extra_token_claims::E
    token_store::Union{AccessTokenStore,Nothing}
    allowed_grant_types::Set{String}
    refresh_grant_store::Union{RefreshTokenGrantStore,Nothing}
    refresh_token_ttl::Union{Dates.Second,Nothing}
    token_service::Union{TokenService,Nothing}
end

# the callbacks are closures, which print the values they capture: the authenticator from
# `client_credentials_authenticator` captures every client secret
Base.show(io::IO, x::TokenEndpointConfig) = show_redacted(io, x,
    (:code_store, :token_issuer, :token_store, :allowed_grant_types, :refresh_grant_store, :refresh_token_ttl, :token_service))

"""
    TokenEndpointConfig(; code_store, token_issuer, client_authenticator,
                        token_store=nothing, refresh_token_generator=nothing,
                        extra_token_claims=nothing,
                        allowed_grant_types=["authorization_code"],
                        refresh_grant_store=nothing,
                        refresh_token_ttl_seconds=nothing,
                        token_service=nothing)

Validates and normalizes the callbacks before handing the struct to
[`build_token_endpoint`](@ref).

To support the `refresh_token` grant, add it to `allowed_grant_types` and supply a
`refresh_grant_store` (for example [`InMemoryRefreshTokenGrantStore`](@ref)); the
endpoint then issues a refresh token alongside each access token and honours it
later.  `refresh_token_ttl_seconds` bounds how long a refresh token stays valid
(`nothing` means no expiry).  Refresh tokens are rotated on every use.

When `token_service` is supplied, the endpoint uses its access-token and
refresh-grant stores and its replay-detecting token-family rotation. A custom
`refresh_token_generator` is not accepted in this mode because the service owns
the structured refresh-token format.
"""
function TokenEndpointConfig(;
    code_store,
    token_issuer,
    client_authenticator,
    token_store::Union{AccessTokenStore,Nothing}=nothing,
    refresh_token_generator=nothing,
    extra_token_claims=nothing,
    allowed_grant_types=["authorization_code"],
    refresh_grant_store::Union{RefreshTokenGrantStore,Nothing}=nothing,
    refresh_token_ttl_seconds::Union{Integer,Nothing}=nothing,
    token_service=nothing,
)
    code_store isa AuthorizationCodeStore || throw(ArgumentError("code_store must implement AuthorizationCodeStore"))
    # single-use redemption needs a real compare-and-swap, and codes must expire
    AbstractStores.checkstore(code_store; atomic=true, ttl=true)
    token_issuer isa JWTAccessTokenIssuer || throw(ArgumentError("token_issuer must be a JWTAccessTokenIssuer"))
    client_authenticator isa Function || throw(ArgumentError("client_authenticator must be callable"))
    if token_service !== nothing
        token_service isa TokenService ||
            throw(ArgumentError("token_service must be a TokenService"))
        token_service.issuer === token_issuer || throw(ArgumentError(
            "token_service and token_issuer must use the same issuer"))
        refresh_token_generator === nothing || throw(ArgumentError(
            "token_service owns refresh-token generation; do not pass refresh_token_generator"))
        token_store === nothing || token_store === token_service.access_tokens ||
            throw(ArgumentError("token_store must match token_service.access_tokens"))
        refresh_grant_store === nothing ||
            refresh_grant_store === token_service.refresh_grants ||
            throw(ArgumentError("refresh_grant_store must match token_service.refresh_grants"))
        token_store = token_service.access_tokens
        refresh_grant_store = token_service.refresh_grants
    end
    # every access-token record is written with an expiry derived from its `exp`
    token_store === nothing || AbstractStores.checkstore(token_store; ttl=true)
    allowed = Set(lowercase.(String.(allowed_grant_types)))
    isempty(allowed) && throw(ArgumentError("allowed_grant_types must not be empty"))
    # reject grant types the handler cannot serve, rather than accepting them here and
    # answering every such request with unsupported_grant_type at runtime
    unsupported = setdiff(allowed, SUPPORTED_TOKEN_ENDPOINT_GRANT_TYPES)
    isempty(unsupported) || throw(ArgumentError("Unsupported grant type(s) for the built-in token endpoint: $(join(sort(collect(unsupported)), ", ")); supported: $(join(sort(collect(SUPPORTED_TOKEN_ENDPOINT_GRANT_TYPES)), ", "))"))
    if "refresh_token" in allowed && refresh_grant_store === nothing
        throw(ArgumentError("the refresh_token grant requires a refresh_grant_store (for example InMemoryRefreshTokenGrantStore())"))
    end
    default_refresh = (
        refresh_grant_store === nothing || !("refresh_token" in allowed)
    ) ? (_record, _client) -> nothing : (_record, _client) -> random_state(bytes=32)
    refresh_fn = refresh_token_generator === nothing ? default_refresh : refresh_token_generator
    extra_fn = extra_token_claims === nothing ? (_record, _client) -> Dict{String,Any}() : extra_token_claims
    ttl = if token_service === nothing
        refresh_token_ttl_seconds === nothing ?
            nothing : Dates.Second(Int(refresh_token_ttl_seconds))
    else
        requested_ttl = refresh_token_ttl_seconds === nothing ?
            token_service.refresh_token_ttl :
            Dates.Second(Int(refresh_token_ttl_seconds))
        requested_ttl == token_service.refresh_token_ttl || throw(ArgumentError(
            "refresh_token_ttl_seconds must match token_service"))
        requested_ttl
    end
    ttl !== nothing && Dates.value(ttl) <= 0 && throw(ArgumentError("refresh_token_ttl_seconds must be positive"))
    # rotation consumes the grant, so it needs the same single-use guarantee;
    # TTL only matters when refresh tokens are given a finite lifetime
    refresh_grant_store === nothing ||
        AbstractStores.checkstore(refresh_grant_store; atomic=true, ttl=(ttl !== nothing))
    return TokenEndpointConfig(
        code_store,
        token_issuer,
        client_authenticator,
        refresh_fn,
        extra_fn,
        token_store,
        allowed,
        refresh_grant_store,
        ttl,
        token_service,
    )
end

TokenEndpointConfig(stores::AuthorizationServerStores; kwargs...) =
    TokenEndpointConfig(;
        code_store=stores.authorization_codes,
        token_store=stores.access_tokens,
        refresh_grant_store=stores.refresh_grants,
        kwargs...,
    )

TokenEndpointConfig(
    stores::AuthorizationServerStores,
    service::TokenService;
    kwargs...,
) = TokenEndpointConfig(;
    code_store=stores.authorization_codes,
    token_issuer=service.issuer,
    token_service=service,
    kwargs...,
)

"""
    client_credentials_authenticator(credentials; allow_public=false) -> Function

Builds a helper that authenticates token endpoint requests using a lookup
table of `client_id => client_secret`.  When `allow_public=true` the
authenticator accepts clients that omit credentials, which is useful when
you support both public and confidential apps on the same endpoint.
"""
function client_credentials_authenticator(credentials; allow_public::Bool=false)
    normalized = Dict{String,String}()
    for (k, v) in credentials
        normalized[String(k)] = String(v)
    end
    function authenticate(req::HTTP.Request, params::Dict{String,String})
        credentials = authorization_credentials(req)
        if credentials !== nothing && ascii_lc_isequal(credentials.scheme, "basic")
            encoded = credentials.token
            decoded = try
                String(base64urldecode(encoded))
            catch err
                throw(OAuthError(:invalid_client, "Invalid Authorization header: $(err)"))
            end
            parts = split_basic_credentials(decoded)
            parts === nothing && throw(OAuthError(:invalid_client, "Invalid Authorization credentials"))
            username = try
                decode_form_component(parts[1], "client_id")
            catch err
                err isa OAuthError || rethrow()
                throw(OAuthError(:invalid_client, err.message))
            end
            password = try
                decode_form_component(parts[2], "client_secret")
            catch err
                err isa OAuthError || rethrow()
                throw(OAuthError(:invalid_client, err.message))
            end
            expected = get(normalized, username, nothing)
            expected === nothing && throw(OAuthError(:invalid_client, "Unknown client"))
            secure_compare(password, expected) || throw(OAuthError(:invalid_client, "Invalid client secret"))
            return TokenEndpointClient(username; public=false)
        end
        client_id = get(params, "client_id", nothing)
        client_id === nothing && throw(OAuthError(:invalid_client, "client_id is required"))
        secret = get(params, "client_secret", nothing)
        if secret === nothing
            allow_public || throw(OAuthError(:invalid_client, "client_secret is required"))
            return TokenEndpointClient(client_id; public=true)
        end
        expected = get(normalized, client_id, nothing)
        expected === nothing && throw(OAuthError(:invalid_client, "Unknown client"))
        secure_compare(secret, expected) || throw(OAuthError(:invalid_client, "Invalid client secret"))
        return TokenEndpointClient(client_id; public=false)
    end
    return authenticate
end

function authorization_error_response(message::AbstractString)
    return json_response(Dict("error" => "invalid_request", "error_description" => String(message)); status=400)
end

function authorization_redirect_response(redirect_uri::AbstractString, state::Union{String,Nothing}, params::Vector{Pair{String,String}})
    state === nothing || push!(params, "state" => String(state))
    location = append_query_params(redirect_uri, params)
    headers = prepare_headers([
        "Location" => location,
        "Cache-Control" => "no-store",
        "Pragma" => "no-cache",
    ])
    return HTTP.Response(302, headers, "")
end

function parse_scope_list(scope_value)
    scope_value === nothing && return String[]
    scopes = String[]
    for part in split(String(scope_value))
        isempty(part) && continue
        push!(scopes, String(part))
    end
    return scopes
end

function parse_authorization_details(raw_value, redirect_uri, state)
    raw_value === nothing && return nothing
    return try
        JSON.parse(String(raw_value))
    catch err
        authorization_redirect_response(redirect_uri, state, [ "error" => "invalid_request", "error_description" => "authorization_details must be valid JSON" ])
    end
end

"""
    build_authorization_endpoint(config::AuthorizationEndpointConfig) -> Function

Returns an HTTP handler that implements the OAuth 2.0 authorization
endpoint.  The handler enforces PKCE according to `config.require_pkce` and
`config.allowed_code_challenge_methods` (by default: required, `S256` only),
calls your consent callback, and stores issued codes in the configured store.
"""
function build_authorization_endpoint(config::AuthorizationEndpointConfig)
    function handler(req::HTTP.Request)
        method = request_method(req)
        if !(method == "GET" || method == "POST")
            return HTTP.Response(405, prepare_headers(["Allow" => "GET, POST"]), "")
        end
        pairs = try
            request_param_pairs(req)
        catch err
            err isa OAuthError || rethrow()
            return authorization_error_response(err.message)
        end
        params = last_value_dict(pairs)
        multi = multi_value_dict(pairs)
        client_id = get(params, "client_id", nothing)
        client_id === nothing && return authorization_error_response("client_id is required")
        requested_redirect = get(params, "redirect_uri", nothing)
        redirect_uri = try
            config.redirect_uri_resolver(req, String(client_id), requested_redirect)
        catch err
            if err isa OAuthError
                return authorization_error_response(err.message)
            else
                rethrow()
            end
        end
        redirect_uri === nothing && return authorization_error_response("redirect_uri resolver returned nothing")
        redirect_uri = String(redirect_uri)
        state_value = get(params, "state", nothing)
        response_type = get(params, "response_type", nothing)
        response_type === nothing && return authorization_redirect_response(redirect_uri, state_value, ["error" => "invalid_request", "error_description" => "response_type is required"])
        lowercase(String(response_type)) == "code" || return authorization_redirect_response(redirect_uri, state_value, ["error" => "unsupported_response_type", "error_description" => "Only authorization_code flow is supported"])
        authz_details = parse_authorization_details(get(params, "authorization_details", nothing), redirect_uri, state_value)
        authz_details isa HTTP.Response && return authz_details
        code_challenge = get(params, "code_challenge", nothing)
        method_value = get(params, "code_challenge_method", nothing)
        # RFC 7636 Section 4.3: a missing code_challenge_method defaults to "plain"
        code_challenge_method = if code_challenge === nothing
            nothing
        elseif method_value === nothing
            "PLAIN"
        else
            uppercase(String(method_value))
        end
        if code_challenge === nothing
            config.require_pkce && return authorization_redirect_response(redirect_uri, state_value, ["error" => "invalid_request", "error_description" => "code_challenge is required"])
        else
            code_challenge_method in config.allowed_code_challenge_methods ||
                return authorization_redirect_response(redirect_uri, state_value, ["error" => "invalid_request", "error_description" => "Unsupported code_challenge_method $(code_challenge_method)"])
            challenge = String(code_challenge)
            valid_pkce_value(challenge) ||
                return authorization_redirect_response(redirect_uri, state_value, ["error" => "invalid_request", "error_description" => "Invalid code_challenge"])
            code_challenge_method == "S256" && ncodeunits(challenge) != 43 &&
                return authorization_redirect_response(redirect_uri, state_value, ["error" => "invalid_request", "error_description" => "Invalid S256 code_challenge"])
        end
        resources = get(multi, "resource", nothing)
        resource_values = resources === nothing ? String[] : [String(r) for r in resources if !isempty(r)]
        scope_values = parse_scope_list(get(params, "scope", nothing))
        ctx = AuthorizationRequestContext(
            client_id = String(client_id),
            redirect_uri = redirect_uri,
            scope = scope_values,
            state = state_value === nothing ? nothing : String(state_value),
            code_challenge = code_challenge === nothing ? nothing : String(code_challenge),
            code_challenge_method = code_challenge_method,
            resource = resource_values,
            authorization_details = authz_details,
            response_type = String(response_type),
            params = params,
        )
        decision = config.consent_handler(req, ctx)
        decision isa AuthorizationGrantDecision || throw(ArgumentError("consent_handler must return AuthorizationGrantDecision"))
        issued_at = Dates.now(UTC)
        if !decision.approved
            error_code = decision.error === nothing ? "access_denied" : String(decision.error)
            description = decision.error_description
            extra = ["error" => error_code]
            description === nothing || push!(extra, "error_description" => String(description))
            return authorization_redirect_response(ctx.redirect_uri, ctx.state, extra)
        end
        granted_scope = isempty(decision.scope) ? copy(ctx.scope) : [String(s) for s in decision.scope]
        granted_resource = isempty(decision.resource) ? copy(ctx.resource) : [String(r) for r in decision.resource]
        granted_details = decision.authorization_details === nothing ? ctx.authorization_details : decision.authorization_details
        extra_params = Dict{String,String}()
        for (k, v) in decision.extra_params
            extra_params[String(k)] = String(v)
        end
        extra_claims = Dict{String,Any}()
        extra_claims["auth_time"] = datetime_to_unix(issued_at)
        for (k, v) in decision.extra_claims
            extra_claims[String(k)] = v
        end
        code = random_state(bytes=32)
        record = AuthorizationCodeRecord(
            code,
            ctx.client_id,
            ctx.redirect_uri,
            granted_scope,
            decision.subject === nothing ? nothing : String(decision.subject),
            ctx.code_challenge,
            ctx.code_challenge_method,
            issued_at,
            issued_at + config.code_ttl,
            granted_details,
            granted_resource,
            extra_claims,
        )
        store_authorization_code!(config.code_store, record)
        redirect_params = Pair{String,String}["code" => code]
        if ctx.state !== nothing
            push!(redirect_params, "state" => ctx.state)
        end
        for (k, v) in extra_params
            push!(redirect_params, k => v)
        end
        return authorization_redirect_response(ctx.redirect_uri, nothing, redirect_params)
    end
    return handler
end

function token_error_response(code::AbstractString, description::Union{String,Nothing}; status::Integer=400, headers=HTTP.Headers())
    body = Dict{String,Any}("error" => String(code))
    description !== nothing && (body["error_description"] = String(description))
    response_headers = prepare_headers(headers)
    set_request_header!(response_headers, "Content-Type", "application/json")
    set_request_header!(response_headers, "Cache-Control", "no-store")
    set_request_header!(response_headers, "Pragma", "no-cache")
    return HTTP.Response(status, response_headers, JSON.json(body))
end

function verify_pkce(record::AuthorizationCodeRecord, verifier::AbstractString)
    method = record.code_challenge_method === nothing ? "PLAIN" : uppercase(String(record.code_challenge_method))
    method == "PLAIN" && return secure_compare(String(verifier), record.code_challenge)
    method == "S256" || throw(OAuthError(:invalid_grant, "Unsupported code_challenge_method $(method)"))
    challenge = try
        pkce_challenge(String(verifier))
    catch err
        throw(OAuthError(:invalid_grant, "Invalid code_verifier: $(err)"))
    end
    return secure_compare(challenge, record.code_challenge)
end

function handle_authorization_code_grant(config::TokenEndpointConfig, req::HTTP.Request, params::Dict{String,String})
    code_value = get(params, "code", nothing)
    code_value === nothing && return token_error_response("invalid_request", "code is required")
    redirect_uri = get(params, "redirect_uri", nothing)
    redirect_uri === nothing && return token_error_response("invalid_request", "redirect_uri is required")
    client = try
        config.client_authenticator(req, params)
    catch err
        if err isa OAuthError
            if err.code == :invalid_client
                headers = prepare_headers(["WWW-Authenticate" => "Basic realm=\"token\""])
                return token_error_response("invalid_client", err.message; status=401, headers=headers)
            else
                return token_error_response(String(err.code), err.message)
            end
        else
            rethrow()
        end
    end
    client isa TokenEndpointClient || throw(ArgumentError("client_authenticator must return TokenEndpointClient"))
    record = consume_authorization_code!(config.code_store, code_value)
    record === nothing && return token_error_response("invalid_grant", "authorization code is invalid or has already been used")
    now_time = Dates.now(UTC)
    now_time > record.expires_at && return token_error_response("invalid_grant", "authorization code expired")
    record.client_id == client.client_id || return token_error_response("invalid_grant", "authorization code was issued to a different client")
    record.redirect_uri == String(redirect_uri) || return token_error_response("invalid_grant", "redirect_uri mismatch")
    if record.code_challenge !== nothing
        verifier = get(params, "code_verifier", nothing)
        verifier === nothing && return token_error_response("invalid_grant", "code_verifier is required")
        verify_pkce(record, verifier) || return token_error_response("invalid_grant", "code_verifier mismatch")
    end
    extra_claims = Dict{String,Any}()
    for (k, v) in record.extra_claims
        extra_claims[String(k)] = v
    end
    custom_claims = config.extra_token_claims(record, client)
    for (k, v) in custom_claims
        extra_claims[String(k)] = v
    end
    pair = nothing
    issued = if config.token_service === nothing
        issue_access_token(
            config.token_issuer;
            subject=record.subject,
            client_id=record.client_id,
            scope=record.scope,
            authorization_details=record.authorization_details,
            extra_claims,
            store=config.token_store,
            now=now_time,
        )
    elseif "refresh_token" in config.allowed_grant_types
        pair = issue_token_pair!(
            config.token_service;
            client_id=record.client_id,
            subject=record.subject,
            scope=record.scope,
            resource=record.resource,
            authorization_details=record.authorization_details,
            extra_claims,
            now=now_time,
        )
        pair.access_token
    else
        issue_access_token(
            config.token_service;
            subject=record.subject,
            client_id=record.client_id,
            scope=record.scope,
            authorization_details=record.authorization_details,
            extra_claims,
            now=now_time,
        )
    end
    response = Dict{String,Any}(
        "access_token" => issued.token,
        "token_type" => "Bearer",
        "expires_in" => config.token_issuer.expires_in,
    )
    !isempty(record.scope) && (response["scope"] = join(record.scope, ' '))
    record.authorization_details !== nothing && (response["authorization_details"] = record.authorization_details)
    !isempty(record.resource) && (response["resource"] = record.resource)
    if pair !== nothing
        response["refresh_token"] = pair.refresh_token
    else
        refresh_token = config.refresh_token_generator(record, client)
        refresh_token === nothing && return token_success_response(response)
        response["refresh_token"] = String(refresh_token)
        persist_refresh_grant!(config, String(refresh_token), client.client_id, record.subject, record.scope, record.resource, record.authorization_details, extra_claims, now_time)
    end
    return token_success_response(response)
end

function token_success_response(response::Dict{String,Any})
    headers = prepare_headers([
        "Content-Type" => "application/json",
        "Cache-Control" => "no-store",
        "Pragma" => "no-cache",
    ])
    return HTTP.Response(200, headers, JSON.json(response))
end

function persist_refresh_grant!(
    config::TokenEndpointConfig,
    token::String,
    client_id,
    subject,
    scope,
    resource,
    authorization_details,
    extra_claims,
    now::DateTime;
    expires_at=missing,
)
    store = config.refresh_grant_store
    store === nothing && return nothing
    deadline = expires_at === missing ?
        (config.refresh_token_ttl === nothing ? nothing : now + config.refresh_token_ttl) :
        expires_at
    record = RefreshTokenGrantRecord(
        token,
        String(client_id),
        subject === nothing ? nothing : String(subject),
        [String(s) for s in scope],
        [String(r) for r in resource],
        authorization_details,
        Dict{String,Any}(extra_claims),
        now,
        deadline,
    )
    store_refresh_token_grant!(store, record; now=now)
    return record
end

function handle_token_service_refresh(
    config::TokenEndpointConfig,
    client::TokenEndpointClient,
    token_value::String,
    params::Dict{String,String},
    now_time::DateTime,
)
    service = config.token_service
    service === nothing && error("token service is not configured")
    # Read only immutable grant metadata for the application's claims callback.
    # The atomic rotation below remains the authority on whether the token wins.
    active_record = lookup_refresh_token_grant(service, token_value)
    custom_claims = Dict{String,Any}()
    if active_record !== nothing && active_record.client_id == client.client_id
        for (key, value) in config.extra_token_claims(active_record, client)
            custom_claims[String(key)] = value
        end
    end
    requested_scope = get(params, "scope", nothing)
    scope = requested_scope === nothing ? nothing : parse_scope_list(requested_scope)
    pair = try
        refresh_token_pair!(
            service,
            token_value;
            client_id=client.client_id,
            scope,
            extra_claims=custom_claims,
            now=now_time,
        )
    catch error
        error isa OAuthError || rethrow()
        return token_error_response(String(error.code), error.message)
    end
    response = Dict{String,Any}(
        "access_token" => pair.access_token.token,
        "token_type" => "Bearer",
        "expires_in" => service.issuer.expires_in,
        "refresh_token" => pair.refresh_token,
    )
    !isempty(pair.access_token.scope) &&
        (response["scope"] = join(pair.access_token.scope, ' '))
    grant = pair.refresh_grant
    grant.authorization_details !== nothing &&
        (response["authorization_details"] = grant.authorization_details)
    !isempty(grant.resource) && (response["resource"] = grant.resource)
    return token_success_response(response)
end

function handle_refresh_token_grant(config::TokenEndpointConfig, req::HTTP.Request, params::Dict{String,String})
    store = config.refresh_grant_store
    store === nothing && return token_error_response("unsupported_grant_type", "Grant type refresh_token is not supported")
    token_value = get(params, "refresh_token", nothing)
    token_value === nothing && return token_error_response("invalid_request", "refresh_token is required")
    client = try
        config.client_authenticator(req, params)
    catch err
        if err isa OAuthError
            if err.code == :invalid_client
                headers = prepare_headers(["WWW-Authenticate" => "Basic realm=\"token\""])
                return token_error_response("invalid_client", err.message; status=401, headers=headers)
            else
                return token_error_response(String(err.code), err.message)
            end
        else
            rethrow()
        end
    end
    client isa TokenEndpointClient || throw(ArgumentError("client_authenticator must return TokenEndpointClient"))
    now_time = Dates.now(UTC)
    if config.token_service !== nothing &&
       _parse_refresh_family_token(token_value) !== nothing
        return handle_token_service_refresh(
            config,
            client,
            String(token_value),
            params,
            now_time,
        )
    end
    record = lookup_refresh_token_grant(store, token_value)
    record === nothing && return token_error_response("invalid_grant", "refresh token is invalid or has already been used")
    if record.expires_at !== nothing && now_time > record.expires_at
        consume_refresh_token_grant!(store, token_value)
        return token_error_response("invalid_grant", "refresh token expired")
    end
    record.client_id == client.client_id || return token_error_response("invalid_grant", "refresh token was issued to a different client")
    # RFC 6749 Section 6: a requested scope must not exceed the originally granted scope
    granted_scope = copy(record.scope)
    requested = get(params, "scope", nothing)
    if requested !== nothing
        requested_scope = parse_scope_list(requested)
        extra = [s for s in requested_scope if !(s in record.scope)]
        isempty(extra) || return token_error_response("invalid_scope", "Requested scope exceeds the original grant: $(join(sort(extra), ", "))")
        granted_scope = requested_scope
    end
    # Consume only after all request-specific validation succeeds. This keeps a
    # wrong-client or invalid-scope request from invalidating a legitimate grant.
    record = consume_refresh_token_grant!(store, token_value)
    record === nothing && return token_error_response("invalid_grant", "refresh token is invalid or has already been used")
    extra_claims = Dict{String,Any}()
    for (k, v) in record.extra_claims
        extra_claims[String(k)] = v
    end
    custom_claims = config.extra_token_claims(record, client)
    for (k, v) in custom_claims
        extra_claims[String(k)] = v
    end
    issued = issue_access_token(
        config.token_issuer;
        subject = record.subject,
        client_id = record.client_id,
        scope = granted_scope,
        authorization_details = record.authorization_details,
        extra_claims = extra_claims,
        store = config.token_store,
        now = now_time,
    )
    response = Dict{String,Any}(
        "access_token" => issued.token,
        "token_type" => "Bearer",
        "expires_in" => config.token_issuer.expires_in,
    )
    !isempty(granted_scope) && (response["scope"] = join(granted_scope, ' '))
    record.authorization_details !== nothing && (response["authorization_details"] = record.authorization_details)
    !isempty(record.resource) && (response["resource"] = record.resource)
    new_refresh = config.refresh_token_generator(record, client)
    if new_refresh !== nothing
        response["refresh_token"] = String(new_refresh)
        next_expiry = record.expires_at === nothing ? missing : record.expires_at
        persist_refresh_grant!(
            config,
            String(new_refresh),
            record.client_id,
            record.subject,
            record.scope,
            record.resource,
            record.authorization_details,
            record.extra_claims,
            now_time;
            expires_at=next_expiry,
        )
    end
    return token_success_response(response)
end

"""
    build_token_endpoint(config::TokenEndpointConfig) -> Function

Creates a handler that implements the OAuth 2.0 token endpoint for the
`authorization_code` grant and, when a `refresh_grant_store` is configured, the
`refresh_token` grant.  It verifies client credentials, enforces PKCE, issues JWT
access tokens, and rotates refresh tokens on every use.
"""
function build_token_endpoint(config::TokenEndpointConfig)
    function handler(req::HTTP.Request)
        request_method(req) == "POST" || return HTTP.Response(405, prepare_headers(["Allow" => "POST"]), "")
        content_type = lowercase(String(header_value(req.headers, "Content-Type", "")))
        startswith(content_type, "application/x-www-form-urlencoded") || return token_error_response("invalid_request", "Content-Type must be application/x-www-form-urlencoded")
        pairs = try
            request_param_pairs(req)
        catch err
            err isa OAuthError || rethrow()
            return token_error_response("invalid_request", err.message)
        end
        params = last_value_dict(pairs)
        grant_type = get(params, "grant_type", nothing)
        grant_type === nothing && return token_error_response("invalid_request", "grant_type is required")
        normalized_grant = lowercase(String(grant_type))
        normalized_grant in config.allowed_grant_types || return token_error_response("unsupported_grant_type", "Grant type $(grant_type) is not supported")
        if normalized_grant == "authorization_code"
            return handle_authorization_code_grant(config, req, params)
        elseif normalized_grant == "refresh_token"
            return handle_refresh_token_grant(config, req, params)
        else
            return token_error_response("unsupported_grant_type", "Grant type $(grant_type) is not supported")
        end
    end
    return handler
end

"""
    EndpointAuthenticator

Abstract interface for authenticating callers of management endpoints
(`introspection`, `revocation`, etc.).
"""
abstract type EndpointAuthenticator end

"""
    AllowAllAuthenticator()

Sentinel authenticator that accepts every request.

!!! warning
    Intended for tests and localhost development only. Using it on a reachable
    introspection or revocation endpoint leaves that endpoint open to anyone.
"""
struct AllowAllAuthenticator <: EndpointAuthenticator end

"""
    BasicCredentialsAuthenticator(; credentials, realm=\"oauth2\")

Validates HTTP Basic credentials for management endpoints.  Pass a
`Dict(\"client\" => \"secret\")` style table for quick setups.
"""
struct BasicCredentialsAuthenticator <: EndpointAuthenticator
    realm::String
    credentials::Dict{String,String}
end

Base.show(io::IO, x::BasicCredentialsAuthenticator) = show_redacted(io, x, (:realm,))

"""
    BasicCredentialsAuthenticator(; credentials, realm=\"oauth2\")

Normalizes the provided credential table into strings and returns a
`BasicCredentialsAuthenticator`.
"""
function BasicCredentialsAuthenticator(; credentials, realm::AbstractString="oauth2")
    isempty(credentials) && throw(ArgumentError("credentials must not be empty"))
    dict = Dict{String,String}()
    for (k, v) in credentials
        dict[String(k)] = String(v)
    end
    return BasicCredentialsAuthenticator(String(realm), dict)
end

authenticate_request(::AllowAllAuthenticator, _req::HTTP.Request) = true
function authenticate_request(auth::BasicCredentialsAuthenticator, req::HTTP.Request)
    credentials = authorization_credentials(req)
    if credentials === nothing || !ascii_lc_isequal(credentials.scheme, "basic")
        return false
    end
    encoded = credentials.token
    decoded = try
        String(base64urldecode(encoded))
    catch
        return false
    end
    parts = split_basic_credentials(decoded)
    parts === nothing && return false
    username, password = parts
    expected = get(auth.credentials, username, nothing)
    return expected !== nothing && secure_compare(password, expected)
end

auth_challenge_headers(::AllowAllAuthenticator) = HTTP.Headers()
function auth_challenge_headers(auth::BasicCredentialsAuthenticator)
    header = "Basic realm=\"$(auth.realm)\", charset=\"UTF-8\""
    return prepare_headers(["WWW-Authenticate" => header])
end

# These endpoints previously defaulted to AllowAllAuthenticator(), which silently
# left them open to anyone who could reach them. Choosing is now mandatory, so an
# unauthenticated endpoint can only ever be a deliberate decision.
function require_endpoint_authenticator(authenticator, builder::AbstractString, endpoint::AbstractString)
    authenticator === nothing && throw(ArgumentError(
        "$(builder) requires an `authenticator`: an unauthenticated $(endpoint) endpoint is open to anyone " *
        "(RFC 7662/7009 require client authentication). Pass authenticator=BasicCredentialsAuthenticator(credentials=...), " *
        "or authenticator=AllowAllAuthenticator() to opt out explicitly for tests and localhost."))
    return authenticator
end

function unauthorized_endpoint_response(authenticator::EndpointAuthenticator)
    headers = auth_challenge_headers(authenticator)
    return HTTP.Response(401, headers, "")
end

struct VerificationKey
    kid::Union{String,Nothing}
    alg::Union{Symbol,Nothing}
    use::Union{String,Nothing}
    kty::String
    verifier::JWTVerifier
end

function VerificationKey(; kid=nothing, alg=nothing, use=nothing, kty, verifier)
    kid_val = kid === nothing ? nothing : String(kid)
    alg_val = alg === nothing ? nothing : Symbol(alg)
    use_val = use === nothing ? nothing : String(use)
    return VerificationKey(kid_val, alg_val, use_val, String(kty), verifier)
end

"""
    TokenValidationConfig(; issuer, audience, jwks,
                          allowed_algs=(:RS256, :PS256, :ES256, :ES384, :EDDSA),
                          leeway_seconds=60)

Settings for [`validate_jwt_access_token`](@ref): the expected `issuer`, the
accepted `audience` values (a token must name at least one; an empty list skips
the check), the issuer's signing keys as a JWKS, the accepted signing
algorithms, and the allowed clock skew in seconds. DPoP replay protection is
configured on [`protected_resource_middleware`](@ref) instead.
"""
struct TokenValidationConfig
    issuer::String
    audience::Vector{String}
    allowed_algs::Set{Symbol}
    leeway::Dates.Second
    keys::Vector{VerificationKey}
end

"""
    AccessTokenClaims

Result of [`validate_jwt_access_token`](@ref).  Exposes common claims such
as `sub`, `aud`, `scope`, and DPoP confirmation digest.
"""
struct AccessTokenClaims
    token::String
    subject::Union{String,Nothing}
    client_id::Union{String,Nothing}
    scope::Vector{String}
    audience::Vector{String}
    expires_at::DateTime
    issued_at::Union{DateTime,Nothing}
    claims::Dict{String,Any}
    confirmation_jkt::Union{String,Nothing}
end

Base.show(io::IO, x::AccessTokenClaims) = show_redacted(io, x,
    (:subject, :client_id, :scope, :audience, :expires_at, :issued_at, :claims, :confirmation_jkt))

function AccessTokenClaims(; token, subject, client_id, scope, audience, expires_at, issued_at, claims, confirmation_jkt=nothing)
    return AccessTokenClaims(
        String(token),
        subject,
        client_id,
        scope,
        audience,
        expires_at,
        issued_at,
        claims,
        confirmation_jkt === nothing ? nothing : String(confirmation_jkt),
    )
end

function TokenValidationConfig(; issuer, audience, jwks, allowed_algs=(:RS256, :PS256, :ES256, :ES384, :EDDSA), leeway_seconds::Integer=60)
    aud = normalize_string_vector(audience)
    allowed = Set(Symbol.(allowed_algs))
    keys = build_verification_keys(jwks)
    isempty(keys) && throw(ArgumentError("jwks must contain at least one key"))
    return TokenValidationConfig(String(issuer), aud, allowed, Dates.Second(leeway_seconds), keys)
end

function build_verification_keys(jwks)
    key_entries = jwks isa AbstractDict ? (haskey(jwks, "keys") ? jwks["keys"] : jwks) : jwks
    key_entries isa AbstractVector || throw(ArgumentError("jwks must be a AbstractDict or AbstractVector"))
    keys = VerificationKey[]
    for item in key_entries
        item isa AbstractDict || throw(ArgumentError("each JWKS entry must be an object"))
        haskey(item, "kty") || throw(ArgumentError("JWKS entry is missing the required kty member"))
        kty = uppercase(String(item["kty"]))
        kid = haskey(item, "kid") ? String(item["kid"]) : nothing
        alg = haskey(item, "alg") ? Symbol(uppercase(String(item["alg"]))) : nothing
        use = haskey(item, "use") ? String(item["use"]) : nothing
        key_ops = get(item, "key_ops", nothing)
        enforce_signature_key_intent(use, key_ops, kid)
        verifier = if kty == "RSA"
            n = haskey(item, "n") ? base64urldecode(String(item["n"])) : error("RSA JWK missing modulus")
            e = haskey(item, "e") ? base64urldecode(String(item["e"])) : error("RSA JWK missing exponent")
            rsa_verifier_from_components(Vector{UInt8}(n), Vector{UInt8}(e))
        elseif kty == "EC"
            crv = haskey(item, "crv") ? String(item["crv"]) : error("EC JWK missing curve")
            curve = crv == "P-256" ? :P256 : crv == "P-384" ? :P384 : error("Unsupported EC curve $(crv)")
            x = haskey(item, "x") ? base64urldecode(String(item["x"])) : error("EC JWK missing x coordinate")
            y = haskey(item, "y") ? base64urldecode(String(item["y"])) : error("EC JWK missing y coordinate")
            ecc_verifier_from_coordinates(Vector{UInt8}(x), Vector{UInt8}(y), curve)
        elseif kty == "OKP"
            crv = haskey(item, "crv") ? String(item["crv"]) : error("OKP JWK missing curve")
            crv == "Ed25519" || error("Unsupported OKP curve $(crv)")
            x = haskey(item, "x") ? base64urldecode(String(item["x"])) : error("OKP JWK missing x coordinate")
            eddsa_verifier_from_bytes(Vector{UInt8}(x))
        else
            error("Unsupported JWK kty $(kty)")
        end
        push!(keys, VerificationKey(kid=kid, alg=alg, use=use, kty=kty, verifier=verifier))
    end
    return keys
end

function enforce_signature_key_intent(use::Union{String,Nothing}, key_ops, kid::Union{String,Nothing})
    label = kid === nothing ? "<unnamed>" : kid
    if use !== nothing && lowercase(String(use)) != "sig"
        throw(ArgumentError("JWK $(label) declares use=$(use) and cannot be used for signature verification"))
    end
    key_ops === nothing && return
    key_ops isa AbstractVector || throw(ArgumentError("JWK $(label) key_ops must be an array of strings"))
    ops = String[]
    for op in key_ops
        op isa AbstractString || continue
        push!(ops, lowercase(String(op)))
    end
    isempty(ops) && throw(ArgumentError("JWK $(label) key_ops must include verify"))
    "verify" in ops || throw(ArgumentError("JWK $(label) key_ops does not include verify"))
end

function select_verification_key(config::TokenValidationConfig, alg::Symbol, kid::Union{String,Nothing})
    for key in config.keys
        if kid !== nothing && key.kid !== nothing && key.kid != kid
            continue
        end
        if key.alg !== nothing && key.alg != alg
            continue
        end
        if (key.verifier isa RSAVerifier && alg in SUPPORTED_RSA_ALGS) ||
           (key.verifier isa ECVerifier && alg in SUPPORTED_EC_ALGS) ||
           (key.verifier isa EdDSAVerifier && alg in SUPPORTED_OKP_ALGS)
            return key
        end
    end
    throw(OAuthError(:invalid_token, "No matching verification key for alg $(alg)"))
end

function parse_audience(value)
    if value isa AbstractVector
        all(v -> v isa AbstractString, value) ||
            throw(OAuthError(:invalid_token, "aud claim must contain only strings"))
        return [String(v) for v in value]
    elseif value isa AbstractString
        return [String(value)]
    else
        throw(OAuthError(:invalid_token, "aud claim must be a string or array of strings"))
    end
end

function parse_scope_claim(payload)
    if haskey(payload, "scope")
        value = payload["scope"]
        if value isa AbstractString
            return split(String(value))
        elseif value isa AbstractVector
            all(v -> v isa AbstractString, value) ||
                throw(OAuthError(:invalid_token, "scope claim must contain only strings"))
            return [String(v) for v in value]
        end
        throw(OAuthError(:invalid_token, "scope claim must be a string or array of strings"))
    elseif haskey(payload, "scp")
        value = payload["scp"]
        if value isa AbstractString
            return split(String(value))
        elseif value isa AbstractVector
            all(v -> v isa AbstractString, value) ||
                throw(OAuthError(:invalid_token, "scp claim must contain only strings"))
            return [String(v) for v in value]
        end
        throw(OAuthError(:invalid_token, "scp claim must be a string or array of strings"))
    end
    return String[]
end

function extract_confirmation_thumbprint(payload)
    haskey(payload, "cnf") || return nothing
    cnf = payload["cnf"]
    cnf isa AbstractDict || throw(OAuthError(:invalid_token, "cnf claim must be an object"))
    value = get(cnf, "jkt", nothing)
    value === nothing && return nothing
    value isa AbstractString || throw(OAuthError(:invalid_token, "cnf.jkt claim must be a string"))
    return String(value)
end

function optional_string_claim(payload, name::AbstractString)
    haskey(payload, name) || return nothing
    value = payload[name]
    value isa AbstractString || throw(OAuthError(:invalid_token, "$(name) claim must be a string"))
    return String(value)
end

function parse_numeric_claim(value::Bool)
    return nothing
end

# Seconds since the epoch for 9999-12-31T23:59:59. A NumericDate beyond it is
# not a usable time and would overflow the DateTime arithmetic.
const MAX_NUMERIC_DATE = 253402300799

# The time a JWT NumericDate claim names, or `nothing` when `value` is not a
# number (or numeric string) between the epoch and the year 9999.
function parse_numeric_claim(value)
    seconds = if value isa Integer
        value
    elseif value isa Real
        isfinite(value) || return nothing
        floor(value)
    elseif value isa AbstractString
        tryparse(Int, value)
    else
        nothing
    end
    seconds === nothing && return nothing
    0 <= seconds <= MAX_NUMERIC_DATE || return nothing
    return Dates.unix2datetime(Int(seconds))
end

"""
    validate_jwt_access_token(token, config; now=Dates.now(UTC), required_scopes=String[]) -> AccessTokenClaims

Checks a JWT access token's signature, issuer, audience, time limits, and required
scopes. Returns `AccessTokenClaims`, including any DPoP key thumbprint. DPoP proof
and replay checks are performed by [`protected_resource_middleware`](@ref).
Throws `OAuthError` if validation fails.
"""
function validate_jwt_access_token(token::AbstractString, config::TokenValidationConfig; now::DateTime=Dates.now(UTC), required_scopes=String[])
    header, payload, signature, signing_input = decode_compact_jwt(token)
    haskey(header, "alg") || throw(OAuthError(:invalid_token, "Missing alg"))
    header["alg"] isa AbstractString || throw(OAuthError(:invalid_token, "alg header must be a string"))
    alg = find_alg(header["alg"], config.allowed_algs)
    alg === nothing && throw(OAuthError(:invalid_token, "Disallowed alg $(header["alg"])"))
    kid = (haskey(header, "kid") && header["kid"] isa AbstractString) ? String(header["kid"]) : nothing
    key = select_verification_key(config, alg, kid)
    verify_jws(key.verifier, alg, signing_input, signature) || throw(OAuthError(:invalid_token, "JWT signature invalid"))
    iss = (haskey(payload, "iss") && payload["iss"] isa AbstractString) ? String(payload["iss"]) : nothing
    iss == config.issuer || throw(OAuthError(:invalid_token, "Issuer mismatch"))
    expires_at = parse_numeric_claim(get(payload, "exp", nothing))
    expires_at === nothing && throw(OAuthError(:invalid_token, "Missing exp"))
    now > expires_at + config.leeway && throw(OAuthError(:invalid_token, "Token expired"))
    nbf = haskey(payload, "nbf") ? parse_numeric_claim(payload["nbf"]) : nothing
    haskey(payload, "nbf") && nbf === nothing && throw(OAuthError(:invalid_token, "nbf claim must be numeric"))
    nbf !== nothing && now + config.leeway < nbf && throw(OAuthError(:invalid_token, "Token not yet valid"))
    issued_at = haskey(payload, "iat") ? parse_numeric_claim(payload["iat"]) : nothing
    haskey(payload, "iat") && issued_at === nothing && throw(OAuthError(:invalid_token, "iat claim must be numeric"))
    issued_at !== nothing && issued_at - config.leeway > now && throw(OAuthError(:invalid_token, "Token issued in the future"))
    aud_claim = parse_audience(get(payload, "aud", String[]))
    if !isempty(config.audience)
        any(in(config.audience), aud_claim) || throw(OAuthError(:invalid_token, "Audience mismatch"))
    end
    scope_claims = parse_scope_claim(payload)
    confirmation_jkt = extract_confirmation_thumbprint(payload)
    if !isempty(required_scopes)
        missing = [scope for scope in required_scopes if !(scope in scope_claims)]
        !isempty(missing) && throw(OAuthError(:insufficient_scope, "Missing required scopes: $(join(missing, ", "))"))
    end
    claims = Dict{String,Any}()
    for (k, v) in payload
        claims[String(k)] = v
    end
    return AccessTokenClaims(
        token = String(token),
        subject = optional_string_claim(payload, "sub"),
        client_id = haskey(payload, "client_id") ? optional_string_claim(payload, "client_id") : optional_string_claim(payload, "azp"),
        scope = scope_claims,
        audience = aud_claim,
        expires_at = expires_at,
        issued_at = issued_at,
        claims = claims,
        confirmation_jkt = confirmation_jkt,
    )
end

function quote_auth_value(value)
    escaped = replace(String(value), "\"" => "\\\"")
    return "\"$(escaped)\""
end

struct ResourceOrigin
    scheme::String
    host::String
    port::Union{Int,Nothing}
end

function ResourceOrigin(url::AbstractString)
    uri = parse_uri_or_throw(String(url), "resource_metadata_url")
    scheme = lowercase(String(uri.scheme))
    host = uri.host === nothing ? "" : lowercase(String(uri.host))
    port_value = uri.port
    port = if port_value === nothing
        scheme == "https" ? 443 :
        scheme == "http" ? 80 : nothing
    elseif port_value isa Integer
        port_value
    else
        tryparse(Int, port_value)
    end
    return ResourceOrigin(scheme, host, port)
end

function normalized_request_url(req::HTTP.Request, origin::ResourceOrigin)
    target = String(req.target)
    uri = try
        HTTP.URI(target)
    catch
        HTTP.URI("/" * target)
    end
    req_scheme = String(uri.scheme)
    scheme = isempty(req_scheme) ? origin.scheme : lowercase(req_scheme)
    req_host = uri.host === nothing ? "" : String(uri.host)
    host = isempty(req_host) ? origin.host : lowercase(req_host)
    port_value = uri.port
    port = if port_value === nothing
        origin.port
    elseif port_value isa Integer
        port_value
    else
        tryparse(Int, port_value)
    end
    path = String(uri.path)
    isempty(path) && (path = "/")
    query = String(uri.query)
    base = string(scheme, "://", host)
    if port !== nothing && !is_default_port(scheme, port)
        base = string(base, ":", port)
    end
    absolute = isempty(query) ? base * path : base * path * "?" * query
    return normalize_dpop_url(absolute)
end

# DPoP proofs are verified with the EC or RSA key they carry
const DPOP_PROOF_ALGS = union(SUPPORTED_EC_ALGS, SUPPORTED_RSA_ALGS)

function build_dpop_verifier_from_jwk(jwk::Dict{String,Any}, alg::Symbol)
    kty_value = get(jwk, "kty", nothing)
    kty_value isa AbstractString || throw(OAuthError(:invalid_token, "DPoP proof missing key type"))
    kty = uppercase(String(kty_value))
    if kty == "EC"
        crv = get(jwk, "crv", nothing)
        crv isa AbstractString || throw(OAuthError(:invalid_token, "DPoP proof missing EC curve"))
        curve_symbol = crv == "P-256" ? :P256 : crv == "P-384" ? :P384 : throw(OAuthError(:invalid_token, "Unsupported EC curve $(crv) for DPoP"))
        alg in SUPPORTED_EC_ALGS || throw(OAuthError(:invalid_token, "Unsupported DPoP alg $(alg) for EC key"))
        x_val = get(jwk, "x", nothing)
        y_val = get(jwk, "y", nothing)
        x_val isa AbstractString || throw(OAuthError(:invalid_token, "DPoP proof missing EC x coordinate"))
        y_val isa AbstractString || throw(OAuthError(:invalid_token, "DPoP proof missing EC y coordinate"))
        return try
            x_bytes = Vector{UInt8}(base64urldecode(String(x_val)))
            y_bytes = Vector{UInt8}(base64urldecode(String(y_val)))
            ecc_verifier_from_coordinates(x_bytes, y_bytes, curve_symbol)
        catch err
            err isa OAuthError && rethrow()
            throw(OAuthError(:invalid_token, "Invalid DPoP EC key: $(err)"))
        end
    elseif kty == "RSA"
        alg in SUPPORTED_RSA_ALGS || throw(OAuthError(:invalid_token, "Unsupported DPoP alg $(alg) for RSA key"))
        n_val = get(jwk, "n", nothing)
        e_val = get(jwk, "e", nothing)
        n_val isa AbstractString || throw(OAuthError(:invalid_token, "DPoP proof missing RSA modulus"))
        e_val isa AbstractString || throw(OAuthError(:invalid_token, "DPoP proof missing RSA exponent"))
        return try
            n_bytes = Vector{UInt8}(base64urldecode(String(n_val)))
            e_bytes = Vector{UInt8}(base64urldecode(String(e_val)))
            rsa_verifier_from_components(n_bytes, e_bytes)
        catch err
            err isa OAuthError && rethrow()
            throw(OAuthError(:invalid_token, "Invalid DPoP RSA key: $(err)"))
        end
    else
        throw(OAuthError(:invalid_token, "Unsupported DPoP key type $(kty)"))
    end
end

function verify_dpop_proof(
    proof::AbstractString,
    req::HTTP.Request,
    claims::AccessTokenClaims,
    origin::ResourceOrigin,
    replay_cache::DPoPReplayCache,
    now::DateTime,
    max_age::Dates.Second,
    iat_skew::Dates.Second,
    nonce_validator,
)
    header, payload, signature, signing_input = decode_compact_jwt(proof)
    typ_value = get(header, "typ", nothing)
    typ_value isa AbstractString || throw(OAuthError(:invalid_token, "DPoP proof typ must be a string"))
    typ = lowercase(String(typ_value))
    typ == "dpop+jwt" || throw(OAuthError(:invalid_token, "Invalid DPoP proof typ"))
    jwk_value = get(header, "jwk", nothing)
    jwk_value isa AbstractDict || throw(OAuthError(:invalid_token, "DPoP proof missing jwk"))
    jwk = Dict{String,Any}()
    for (k, v) in jwk_value
        jwk[String(k)] = v
    end
    # RFC 9449 Section 4.3: the embedded jwk must be a public key only
    jwk_has_private_material(jwk) && throw(OAuthError(:invalid_token, "DPoP proof jwk must not contain private key material"))
    alg_header = get(header, "alg", nothing)
    alg_header isa AbstractString || throw(OAuthError(:invalid_token, "DPoP proof alg must be a string"))
    alg_value = find_alg(alg_header, DPOP_PROOF_ALGS)
    alg_value === nothing && throw(OAuthError(:invalid_token, "Unsupported DPoP alg $(alg_header)"))
    verifier = build_dpop_verifier_from_jwk(jwk, alg_value)
    verify_jws(verifier, alg_value, signing_input, signature) || throw(OAuthError(:invalid_token, "Invalid DPoP proof signature"))
    thumbprint = try
        jwk_thumbprint(jwk)
    catch err
        throw(OAuthError(:invalid_token, "Invalid DPoP jwk: $(err)"))
    end
    claims.confirmation_jkt === nothing && throw(OAuthError(:invalid_token, "Token is not sender constrained"))
    secure_compare(thumbprint, claims.confirmation_jkt) || throw(OAuthError(:invalid_token, "DPoP key thumbprint mismatch"))
    expected_htu = normalized_request_url(req, origin)
    htu = get(payload, "htu", nothing)
    htu isa AbstractString || throw(OAuthError(:invalid_token, "DPoP proof missing htu"))
    proof_htu = try
        normalize_dpop_url(String(htu))
    catch
        throw(OAuthError(:invalid_token, "DPoP htu is not a valid URL"))
    end
    proof_htu == expected_htu || throw(OAuthError(:invalid_token, "DPoP htu mismatch"))
    htm = get(payload, "htm", nothing)
    htm isa AbstractString || throw(OAuthError(:invalid_token, "DPoP proof missing htm"))
    request_method_value = uppercase(request_method(req))
    uppercase(String(htm)) == request_method_value || throw(OAuthError(:invalid_token, "DPoP htm mismatch"))
    ath = get(payload, "ath", nothing)
    ath isa AbstractString || throw(OAuthError(:invalid_token, "DPoP proof missing ath"))
    token_hash = base64url(SHA.sha256(codeunits(claims.token)))
    secure_compare(String(ath), token_hash) || throw(OAuthError(:invalid_token, "DPoP ath mismatch"))
    iat = parse_numeric_claim(get(payload, "iat", nothing))
    iat === nothing && throw(OAuthError(:invalid_token, "DPoP proof missing iat"))
    iat < now - max_age && throw(OAuthError(:invalid_token, "DPoP proof expired"))
    iat > now + iat_skew && throw(OAuthError(:invalid_token, "DPoP proof issued in the future"))
    nonce_value = get(payload, "nonce", nothing)
    if nonce_validator !== nothing
        valid_nonce = nonce_value isa AbstractString ? nonce_validator(String(nonce_value), req) : false
        valid_nonce || throw(OAuthError(:invalid_token, "DPoP proof nonce invalid"))
    end
    jti = get(payload, "jti", nothing)
    jti isa AbstractString || throw(OAuthError(:invalid_token, "DPoP proof missing jti"))
    record_dpop_proof!(replay_cache, String(jti), now, iat + max_age) || throw(OAuthError(:invalid_token, "DPoP proof replay detected"))
end

"""
    build_www_authenticate_header(resource_metadata_url; realm=nothing, required_scopes=String[], error_code=nothing, error_description=nothing) -> String

Constructs a standards-compliant `WWW-Authenticate` header for Protected
Resource Metadata-based deployments.  Useful when returning 401s from your
resource server.
"""
function build_www_authenticate_header(resource_metadata_url; realm::Union{String,Nothing}=nothing, required_scopes=String[], error_code::Union{String,Nothing}=nothing, error_description::Union{String,Nothing}=nothing)
    parts = ["Bearer"]
    realm_value = quote_auth_value(realm === nothing ? DEFAULT_REALM : realm)
    push!(parts, "realm=$(realm_value)")
    push!(parts, "resource_metadata=$(quote_auth_value(String(resource_metadata_url)))")
    !isempty(required_scopes) && push!(parts, "scope=$(quote_auth_value(join(required_scopes, ' ')))")
    error_code !== nothing && push!(parts, "error=$(quote_auth_value(error_code))")
    error_description !== nothing && push!(parts, "error_description=$(quote_auth_value(error_description))")
    return join(parts, ' ')
end

function unauthorized_response(resource_metadata_url; realm=nothing, required_scopes=String[], error_code=nothing, error_description=nothing, status::Integer=401)
    header = build_www_authenticate_header(resource_metadata_url; realm=realm, required_scopes=required_scopes, error_code=error_code, error_description=error_description)
    return HTTP.Response(status, prepare_headers(["WWW-Authenticate" => header]), "")
end

"""
    protected_resource_middleware(handler, validator; resource_metadata_url, kwargs...)

Builds an HTTP middleware function that validates incoming `Authorization`
headers, enforces scope requirements, and passes the resulting
[`AccessTokenClaims`](@ref) to your handler via the request context. For DPoP
tokens, each proof ID is retained through its accepted lifetime and at least
the retention interval of `dpop_replay_cache`, if supplied.
"""
function protected_resource_middleware(
    handler::Function,
    validator::TokenValidationConfig;
    resource_metadata_url::AbstractString,
    realm=nothing,
    required_scopes=String[],
    context_key::Symbol=:oauth_token,
    verbose::Bool=false,
    sender_constrained_only::Bool=false,
    dpop_replay_cache::Union{DPoPReplayCache,Nothing}=nothing,
    dpop_max_age_seconds::Integer=300,
    dpop_iat_skew_seconds::Integer=60,
    dpop_nonce_validator=nothing,
)
    scopes = [String(s) for s in required_scopes]
    origin = ResourceOrigin(resource_metadata_url)
    replay_cache = dpop_replay_cache === nothing ? DPoPReplayCache(window_seconds=dpop_max_age_seconds) : dpop_replay_cache
    max_age = Dates.Second(dpop_max_age_seconds)
    iat_skew = Dates.Second(dpop_iat_skew_seconds)
    function middleware(req::HTTP.Request)
        creds = authorization_credentials(req)
        creds === nothing && return unauthorized_response(resource_metadata_url; realm=realm, required_scopes=scopes, error_code="invalid_token", error_description="Missing access token")
        scheme_lc = lowercase(creds.scheme)
        scheme_lc in ("bearer", "dpop") ||
            return unauthorized_response(resource_metadata_url; realm=realm, required_scopes=scopes, error_code="invalid_token", error_description="Unsupported Authorization scheme")
        claims = try
            validate_jwt_access_token(creds.token, validator; required_scopes=scopes)
        catch err
            if err isa OAuthError && err.code == :insufficient_scope
                return unauthorized_response(resource_metadata_url; realm=realm, required_scopes=scopes, error_code="insufficient_scope", error_description=err.message, status=403)
            elseif err isa OAuthError
                return unauthorized_response(resource_metadata_url; realm=realm, required_scopes=scopes, error_code="invalid_token", error_description=err.message)
            else
                rethrow()
            end
        end
        confirmation = claims.confirmation_jkt
        if confirmation !== nothing
            if scheme_lc != "dpop"
                return unauthorized_response(resource_metadata_url; realm=realm, required_scopes=scopes, error_code="invalid_token", error_description="DPoP tokens must use the DPoP Authorization scheme")
            end
            proof_header = header_value(req.headers, "DPoP", "")
            if isempty(proof_header)
                return unauthorized_response(resource_metadata_url; realm=realm, required_scopes=scopes, error_code="invalid_token", error_description="Missing DPoP proof")
            end
            now_time = Dates.now(UTC)
            try
                verify_dpop_proof(
                    proof_header,
                    req,
                    claims,
                    origin,
                    replay_cache,
                    now_time,
                    max_age,
                    iat_skew,
                    dpop_nonce_validator,
                )
            catch err
                if err isa OAuthError
                    return unauthorized_response(resource_metadata_url; realm=realm, required_scopes=scopes, error_code="invalid_token", error_description=err.message)
                else
                    rethrow()
                end
            end
        else
            if sender_constrained_only
                return unauthorized_response(resource_metadata_url; realm=realm, required_scopes=scopes, error_code="invalid_token", error_description="Sender-constrained tokens required")
            end
            if scheme_lc == "dpop"
                return unauthorized_response(resource_metadata_url; realm=realm, required_scopes=scopes, error_code="invalid_token", error_description="Bearer tokens cannot use the DPoP scheme")
            end
        end
        req.context[context_key] = claims
        return handler(req)
    end
    return middleware
end

"""
    build_introspection_handler(store; authenticator=AllowAllAuthenticator()) -> Function

Produces an HTTP handler that implements RFC 7662 token introspection by
looking up tokens in the provided `store`.  Requests are authenticated via the
`authenticator` keyword argument, which is **required**: RFC 7662 §2.1 requires
introspection to be protected, since an open endpoint lets anyone test captured
tokens for validity.

Pass a real authenticator such as [`BasicCredentialsAuthenticator`](@ref), or
`AllowAllAuthenticator()` to explicitly opt out for tests and localhost.
"""
function build_introspection_handler(store::AccessTokenStore; authenticator::Union{EndpointAuthenticator,Nothing}=nothing)
    authenticator = require_endpoint_authenticator(authenticator, "build_introspection_handler", "introspection")
    function handler(req::HTTP.Request)
        authenticate_request(authenticator, req) || return unauthorized_endpoint_response(authenticator)
        request_method(req) == "POST" || return HTTP.Response(405, prepare_headers(["Allow" => "POST"]), "")
        params = try
            parse_form_urlencoded(request_body_bytes(req))
        catch err
            err isa OAuthError || rethrow()
            return json_no_store_response(Dict("error" => "invalid_request", "error_description" => err.message); status=400)
        end
        token = get(params, "token", nothing)
        token === nothing && return json_no_store_response(Dict("error" => "invalid_request", "error_description" => "token parameter is required"); status=400)
        hint = get(params, "token_type_hint", nothing)
        if hint !== nothing
            hint_lc = lowercase(String(hint))
            hint_lc == "access_token" || return json_no_store_response(Dict("error" => "unsupported_token_type"); status=400)
        end
        record = lookup_access_token(store, token)
        if record === nothing || record.revoked || Dates.now(UTC) > record.expires_at
            return json_no_store_response(Dict("active" => false))
        end
        claims = record.claims
        response = Dict{String,Any}(
            "active" => true,
            "iss" => claimget(claims, "iss"),
            "client_id" => record.client_id,
            "sub" => record.subject,
            "exp" => datetime_to_unix(record.expires_at),
            "iat" => datetime_to_unix(record.issued_at),
            "scope" => join(record.scope, ' '),
            "token_type" => "access_token",
        )
        for name in ("aud", "nbf", "authorization_details", "auth_time", "azp", "username")
            value = claimget(claims, name)
            value === nothing || (response[name] = value)
        end
        return json_no_store_response(response)
    end
    return handler
end

"""
    build_revocation_handler(store; authenticator=AllowAllAuthenticator()) -> Function

Builds an RFC 7009 token revocation endpoint backed by the supplied token
store.  Deletes matching access tokens and returns the appropriate HTTP
response envelope.  The `authenticator` keyword argument is **required**: an
unauthenticated revocation endpoint lets anyone revoke any token they can name,
and RFC 7009 §2.1 requires client authentication.

Pass a real authenticator such as [`BasicCredentialsAuthenticator`](@ref), or
`AllowAllAuthenticator()` to explicitly opt out for tests and localhost.
"""
function build_revocation_handler(store::AccessTokenStore; authenticator::Union{EndpointAuthenticator,Nothing}=nothing)
    authenticator = require_endpoint_authenticator(authenticator, "build_revocation_handler", "revocation")
    function handler(req::HTTP.Request)
        authenticate_request(authenticator, req) || return unauthorized_endpoint_response(authenticator)
        request_method(req) == "POST" || return HTTP.Response(405, prepare_headers(["Allow" => "POST"]), "")
        params = try
            parse_form_urlencoded(request_body_bytes(req))
        catch err
            err isa OAuthError || rethrow()
            return json_no_store_response(Dict("error" => "invalid_request", "error_description" => err.message); status=400)
        end
        token = get(params, "token", nothing)
        token === nothing && return json_no_store_response(Dict("error" => "invalid_request", "error_description" => "token parameter is required"); status=400)
        hint = get(params, "token_type_hint", nothing)
        if hint !== nothing
            hint_lc = lowercase(String(hint))
            hint_lc == "access_token" || return json_no_store_response(Dict("error" => "unsupported_token_type"); status=400)
        end
        revoke_access_token!(store, token)
        headers = prepare_headers([
            "Cache-Control" => "no-store",
            "Pragma" => "no-cache",
        ])
        return HTTP.Response(200, headers, "")
    end
    return handler
end
