using Test
using AbstractStores
using OAuth
using HTTP
using JSON
using Sockets
using Base64
using Random
using Dates
using SHA

fixtures_path(parts...) = joinpath(@__DIR__, "fixtures", parts...)

fixture_string(name) = read(fixtures_path(name), String)

function decode_segment(segment)
    padding = (4 - length(segment) % 4) % 4
    padded = segment * repeat("=", padding)
    return Base64.base64decode(replace(replace(padded, '-' => '+'), '_' => '/'))
end

@testset "Authorization & Token endpoints" begin
    rng_verifier = repeat("a", OAuth.PKCE_VERIFIER_MIN)
    challenge = OAuth.pkce_challenge(rng_verifier)
    code_store = InMemoryAuthorizationCodeStore()
    encode_pairs(dict) = join((string(HTTP.escapeuri(String(k)), "=", HTTP.escapeuri(String(v))) for (k, v) in dict), '&')
    redirect_resolver = (_req, _client_id, redirect_uri) -> begin
        redirect_uri === nothing && throw(OAuthError(:invalid_request, "redirect_uri required"))
        return redirect_uri
    end
    consent_handler = (_req, ctx::AuthorizationRequestContext) -> begin
        grant_authorization("user-9001";
            scope=ctx.scope,
            resource=ctx.resource,
            authorization_details=ctx.authorization_details,
            extra_params=Dict("approved" => "yes"),
            extra_claims=Dict("username" => "user@example.com"))
    end
    auth_config = AuthorizationEndpointConfig(code_store=code_store, redirect_uri_resolver=redirect_resolver, consent_handler=consent_handler)
    query = Dict(
        "response_type" => "code",
        "client_id" => "client-app",
        "redirect_uri" => "https://app.example/callback",
        "scope" => "read write",
        "state" => "xyz",
        "code_challenge" => challenge,
        "code_challenge_method" => "S256",
        "resource" => "https://api.example",
        "authorization_details" => "{\"type\":\"payment\"}",
    )
    authorize_url = "/authorize?" * encode_pairs(query)
    auth_request = HTTP.Request("GET", authorize_url)
    auth_handler = build_authorization_endpoint(auth_config)
    auth_response = auth_handler(auth_request)
    @test auth_response.status == 302
    @test HTTP.header(auth_response.headers, "Cache-Control") == "no-store"
    location = HTTP.header(auth_response.headers, "Location")
    parsed = HTTP.URI(location)
    response_params = Dict{String,String}(HTTP.URIs.queryparams(parsed))
    @test response_params["state"] == "xyz"
    @test response_params["approved"] == "yes"
    code = response_params["code"]
    issued_record = consume_authorization_code!(code_store, code)
    @test issued_record !== nothing
    @test issued_record.scope == ["read", "write"]
    @test issued_record.resource == ["https://api.example"]
    @test issued_record.authorization_details["type"] == "payment"
    @test issued_record.extra_claims["username"] == "user@example.com"
    store_authorization_code!(code_store, issued_record)
    rsa_pem = fixture_string("rsa_private.pem")
    issuer = JWTAccessTokenIssuer(
        issuer = "https://id.example.com",
        audience = ["https://api.example"],
        private_key = rsa_pem,
    )
    client_authenticator = (_req, params::Dict{String,String}) -> begin
        cid = get(params, "client_id", nothing)
        cid === nothing && throw(OAuthError(:invalid_client, "client_id is required"))
        return TokenEndpointClient(cid; public=true)
    end
    token_config = TokenEndpointConfig(
        code_store = code_store,
        token_issuer = issuer,
        client_authenticator = client_authenticator,
        token_store = InMemoryTokenStore(),
    )
    body = Dict(
        "grant_type" => "authorization_code",
        "client_id" => "client-app",
        "redirect_uri" => issued_record.redirect_uri,
        "code" => code,
        "code_verifier" => rng_verifier,
    )
    token_body = encode_pairs(body)
    token_request = HTTP.Request("POST", "/token", ["Content-Type" => "application/x-www-form-urlencoded"], token_body)
    token_handler = build_token_endpoint(token_config)
    token_response = token_handler(token_request)
    @test token_response.status == 200
    @test HTTP.header(token_response.headers, "Cache-Control") == "no-store"
    token_doc = JSON.parse(String(token_response.body))
    @test token_doc["token_type"] == "Bearer"
    @test token_doc["resource"] == ["https://api.example"]
    @test token_doc["authorization_details"]["type"] == "payment"
end

@testset "Secure randomness helpers" begin
    rng_a = MersenneTwister(1234)
    rng_b = MersenneTwister(1234)
    bytes = OAuth.secure_random_bytes(16; rng=rng_a)
    expected = rand(rng_b, UInt8, 16)
    @test bytes == expected
    @test_throws ArgumentError OAuth.secure_random_bytes(0)

    seed_rng = MersenneTwister(42)
    token = OAuth.random_state(rng=seed_rng, bytes=24)
    expected_rng = MersenneTwister(42)
    expected_token = OAuth.base64url(rand(expected_rng, UInt8, 24))
    @test token == expected_token

    rng_seed = 77
    verifier = OAuth.generate_pkce_verifier(rng=MersenneTwister(rng_seed), bytes=48)
    @test verifier.verifier == OAuth.base64url(rand(MersenneTwister(rng_seed), UInt8, 48))
end

@testset "TokenResponse parsing" begin
    issued = DateTime(2024, 1, 1, 0, 0, 0)
    data = Dict(
        "access_token" => "token",
        "token_type" => "Bearer",
        "expires_in" => 3600.5,
        "refresh_token" => "refresh123",
        "authorization_details" => Any[Dict("type" => "payment")],
        "resource" => ["https://resource.example"],
        "issued_token_type" => "urn:ietf:params:oauth:token-type:access_token",
        "custom_field" => 42,
    )
    response = TokenResponse(JSON.parse(JSON.json(data)); issued_at=issued)
    @test response.expires_at == issued + Dates.Second(3600)
    @test response.refresh_token == "refresh123"
    @test response.authorization_details isa Vector
    @test response.resource == ["https://resource.example"]
    @test response.issued_token_type == "urn:ietf:params:oauth:token-type:access_token"
    @test response.extra["custom_field"] == 42
end

@testset "File-based refresh token store" begin
    mktempdir() do dir
        path = joinpath(dir, "refresh.json")
        store = FileBasedRefreshTokenStore(path; permissions=nothing)
        config = PublicClientConfig(client_id="desktop-app")
        @test load_refresh_token(store, config) === nothing
        save_refresh_token!(store, config, "refresh-123")
        @test load_refresh_token(store, config) == "refresh-123"
        doc = JSON.parse(read(path, String))
        @test doc["version"] == 2
        @test doc["encoding"] == "base64"
        @test String(Base64.base64decode(String(doc["refresh_token"]))) == "refresh-123"
        save_refresh_token!(store, config, "second-token")
        @test load_refresh_token(store, config) == "second-token"
        clear_refresh_token!(store, config)
        @test !ispath(path)
    end

    mktempdir() do dir
        nested = joinpath(dir, "tokens", "refresh.json")
        store = FileBasedRefreshTokenStore(nested; permissions=nothing)
        config = PublicClientConfig(client_id="nested-app")
        save_refresh_token!(store, config, "nested-token")
        @test isfile(nested)
    end

    mktempdir() do dir
        path = joinpath(dir, "legacy-token")
        open(path, "w") do io
            write(io, "legacy\n")
        end
        store = FileBasedRefreshTokenStore(path; permissions=nothing)
        config = PublicClientConfig(client_id="legacy-app")
        @test load_refresh_token(store, config) == "legacy"
    end

    mktempdir() do dir
        path = joinpath(dir, "refresh.json")
        lock_path = joinpath(dir, "locks", "refresh.pid")
        store = FileBasedRefreshTokenStore(path; permissions=nothing, lock_path=lock_path, stale_age=0)
        config = PublicClientConfig(client_id="locked-app")
        save_refresh_token!(store, config, "locked-token")
        @test load_refresh_token(store, config) == "locked-token"
        @test !ispath(lock_path)
    end
end

@testset "WWW-Authenticate parsing" begin
    header = "Bearer realm=\"example\", error=\"invalid_token\", error_description=\"Token expired\""
    challenges = parse_www_authenticate(header)
    @test length(challenges) == 1
    chal = challenges[1]
    @test chal.scheme == "Bearer"
    @test chal.params["realm"] == "example"
    @test chal.params["error"] == "invalid_token"
    @test chal.params["error_description"] == "Token expired"

    multi = "Bearer scope=\"openid profile\", Basic realm=\"legacy\""
    multi_chals = parse_www_authenticate(multi)
    @test length(multi_chals) == 2
    @test multi_chals[2].scheme == "Basic"
    @test multi_chals[2].params["realm"] == "legacy"

    for whitespace in ("", " ", "\t", " \t")
        spaced = "Bearer realm=\"api\", error$(whitespace)=$(whitespace)\"invalid_token\", Basic realm=\"backup\""
        parsed = parse_www_authenticate(spaced)
        @test length(parsed) == 2
        @test parsed[1].scheme == "Bearer"
        @test parsed[1].params["error"] == "invalid_token"
        @test parsed[2].scheme == "Basic"
        @test parsed[2].params["realm"] == "backup"

        response = HTTP.Response(401, [
            "WWW-Authenticate" => "DPoP realm=\"api\", error$(whitespace)=$(whitespace)use_dpop_nonce, nonce$(whitespace)=$(whitespace)\"fresh\"",
        ])
        @test OAuth.requires_dpop_nonce_retry(response)
        @test OAuth.dpop_nonce_from_response(response) == "fresh"
    end
end

@testset "Padded authentication challenge tokens" begin
    for token in ("abc=", "abc==", "azAZ09-._~+/=="), whitespace in ("", " \t")
        parsed = OAuth.parse_www_authenticate("Negotiate $token$whitespace, Basic realm=\"backup\"")
        @test length(parsed) == 2
        @test parsed[1].scheme == "Negotiate"
        @test parsed[1].token == token
        @test isempty(parsed[1].params)
        @test parsed[2].params["realm"] == "backup"
        single = only(OAuth.parse_www_authenticate("Negotiate $token$whitespace"))
        @test single.token == token
        @test isempty(single.params)
    end
    params = only(OAuth.parse_www_authenticate("Bearer realm = \"\", error = invalid_token"))
    @test params.token === nothing
    @test params.params == Dict("realm" => "", "error" => "invalid_token")
end

@testset "Authentication parameter case and repeated fields" begin
    parsed = only(parse_www_authenticate("Basic ReAlM=\"MiXeD\""))
    @test parsed.params == Dict("realm" => "MiXeD")
    for prefix in (Pair{String,String}[], [
        "WWW-Authenticate" => "Basic realm=\"first\"",
        "X-Other" => "separate",
    ])
        response = HTTP.Response(401, vcat(prefix, [
            "WWW-Authenticate" => "DPoP ErRoR=use_dpop_nonce, NoNcE=\"MiXeD\"",
        ]))
        @test OAuth.requires_dpop_nonce_retry(response)
        @test OAuth.dpop_nonce_from_response(response) == "MiXeD"
        HTTP.setheader(response, "DPoP-Nonce" => "Preferred")
        @test OAuth.dpop_nonce_from_response(response) == "Preferred"
    end
    @test !OAuth.requires_dpop_nonce_retry(HTTP.Response(401))
    @test OAuth.dpop_nonce_from_response(HTTP.Response(401)) === nothing
end

@testset "Security validations" begin
    function expect_oauth_error(f, code)
        err = try
            f()
            nothing
        catch e
            e
        end
        @test err isa OAuthError
        err isa OAuthError && @test err.code == code
    end

    expect_oauth_error(() -> fetch_protected_resource_metadata("http://resource.example/.well-known/oauth-protected-resource"), :insecure_endpoint)
    expect_oauth_error(() -> fetch_authorization_server_metadata("http://issuer.example"), :insecure_endpoint)
    @test_throws OAuthError ProtectedResourceConfig(authorization_servers=["http://id.invalid"])
    @test_throws OAuthError AuthorizationServerConfig(issuer="https://issuer.example", token_endpoint="http://token.invalid")

    bad_oas_doc = Dict(
        "issuer" => "https://evil.example.com",
        "authorization_endpoint" => "https://id.good/authorize",
        "token_endpoint" => "https://id.good/token",
    )
    bad_responses = Dict(
        "https://id.good/.well-known/oauth-authorization-server" => HTTP.Response(200, JSON.json(bad_oas_doc)),
        "https://id.good/.well-known/openid-configuration" => HTTP.Response(404, ""),
    )
    bad_mock = (
        get = (url; kwargs...) -> begin
            response = get(bad_responses, url, nothing)
            response === nothing && error("Unexpected GET for $url")
            return response
        end,
    )
    expect_oauth_error(() -> fetch_authorization_server_metadata("https://id.good"; http=bad_mock), :metadata_error)
    insecure_oas = Dict(
        "issuer" => "https://id.good",
        "authorization_endpoint" => "https://id.good/authorize",
        "token_endpoint" => "https://id.good/token",
        "jwks_uri" => "http://id.good/jwks",
        "revocation_endpoint" => "https://id.good/revoke",
        "introspection_endpoint" => "https://id.good/introspect",
        "mtls_endpoint_aliases" => Dict(
            "token_endpoint" => "http://id.good/mtls/token",
        ),
    )
    insecure_responses = Dict(
        "https://id.good/.well-known/oauth-authorization-server" => HTTP.Response(200, JSON.json(insecure_oas)),
        "https://id.good/.well-known/openid-configuration" => HTTP.Response(404, ""),
    )
    insecure_mock = (
        get = (url; kwargs...) -> begin
            response = get(insecure_responses, url, nothing)
            response === nothing && error("Unexpected GET for $url")
            return response
        end,
    )
    expect_oauth_error(() -> fetch_authorization_server_metadata("https://id.good"; http=insecure_mock), :insecure_endpoint)

    function make_auth_meta(doc)
        return AuthorizationServerMetadata(JSON.parse(JSON.json(doc)))
    end
    config = PublicClientConfig(client_id="client", redirect_uri="https://app.example/callback")

    pkce_plain_doc = Dict(
        "issuer" => "https://id.plain",
        "authorization_endpoint" => "https://id.plain/authorize",
        "token_endpoint" => "https://id.plain/token",
        "code_challenge_methods_supported" => ["plain"],
        "grant_types_supported" => ["authorization_code"],
    )
    expect_oauth_error(() -> OAuth.prepare_pkce_session(
        make_auth_meta(pkce_plain_doc),
        nothing,
        config;
        state=nothing,
        verifier=nothing,
        open_browser=false,
        wait=false,
        browser_command=nothing,
        extra_authorize_params=Dict{String,String}(),
        verbose=false,
        redirect_uri="https://app.example/callback",
        start_listener=false,
        listener_host=DEFAULT_LOOPBACK_HOST,
        listener_port=DEFAULT_LOOPBACK_PORT,
        listener_path=DEFAULT_LOOPBACK_PATH,
    ), :pkce_unsupported)
    config_plain = PublicClientConfig(client_id="client", redirect_uri="https://app.example/callback", allow_plain_pkce=true)
    session_plain = OAuth.prepare_pkce_session(
        make_auth_meta(pkce_plain_doc),
        nothing,
        config_plain;
        state=nothing,
        verifier=nothing,
        open_browser=false,
        wait=false,
        browser_command=nothing,
        extra_authorize_params=Dict{String,String}(),
        verbose=false,
        redirect_uri="https://app.example/callback",
        start_listener=false,
        listener_host=DEFAULT_LOOPBACK_HOST,
        listener_port=DEFAULT_LOOPBACK_PORT,
        listener_path=DEFAULT_LOOPBACK_PATH,
    )
    @test occursin("code_challenge_method=plain", session_plain.authorization_url)
    @test occursin("code_challenge=$(session_plain.verifier.verifier)", session_plain.authorization_url)

    insecure_doc = Dict(
        "issuer" => "https://id.secure",
        "authorization_endpoint" => "https://id.secure/authorize",
        "token_endpoint" => "https://id.secure/token",
        "code_challenge_methods_supported" => ["S256"],
        "grant_types_supported" => ["authorization_code"],
    )
    insecure_config = PublicClientConfig(client_id="client", redirect_uri="http://app.example/callback")
    expect_oauth_error(() -> OAuth.prepare_pkce_session(
        make_auth_meta(insecure_doc),
        nothing,
        insecure_config;
        state=nothing,
        verifier=nothing,
        open_browser=false,
        wait=false,
        browser_command=nothing,
        extra_authorize_params=Dict{String,String}(),
        verbose=false,
        redirect_uri="http://app.example/callback",
        start_listener=false,
        listener_host=DEFAULT_LOOPBACK_HOST,
        listener_port=DEFAULT_LOOPBACK_PORT,
        listener_path=DEFAULT_LOOPBACK_PATH,
    ), :insecure_endpoint)

    no_auth_code_doc = Dict(
        "issuer" => "https://id.noauth",
        "authorization_endpoint" => "https://id.noauth/authorize",
        "token_endpoint" => "https://id.noauth/token",
        "code_challenge_methods_supported" => ["S256"],
        "grant_types_supported" => ["client_credentials"],
    )
    expect_oauth_error(() -> OAuth.prepare_pkce_session(
        make_auth_meta(no_auth_code_doc),
        nothing,
        config;
        state=nothing,
        verifier=nothing,
        open_browser=false,
        wait=false,
        browser_command=nothing,
        extra_authorize_params=Dict{String,String}(),
        verbose=false,
        redirect_uri="https://app.example/callback",
        start_listener=false,
        listener_host=DEFAULT_LOOPBACK_HOST,
        listener_port=DEFAULT_LOOPBACK_PORT,
        listener_path=DEFAULT_LOOPBACK_PATH,
    ), :metadata_error)

    bad_auth_method_doc = Dict(
        "issuer" => "https://id.badmethod",
        "token_endpoint" => "https://id.badmethod/token",
        "token_endpoint_auth_methods_supported" => ["private_key_jwt"],
        "grant_types_supported" => ["client_credentials"],
    )
    expect_oauth_error(() -> request_client_credentials_token(
        make_auth_meta(bad_auth_method_doc),
        ConfidentialClientConfig(client_id="client", client_secret="secret", scopes=String[]);
        http=HTTP,
    ), :metadata_error)

    missing_client_credentials_doc = Dict(
        "issuer" => "https://id.nogrant",
        "token_endpoint" => "https://id.nogrant/token",
        "grant_types_supported" => ["authorization_code"],
    )
    expect_oauth_error(() -> request_client_credentials_token(
        make_auth_meta(missing_client_credentials_doc),
        ConfidentialClientConfig(client_id="client", client_secret="secret", scopes=String[]);
        http=HTTP,
    ), :metadata_error)
end

@testset "Metadata parsing" begin
    prm_doc = Dict(
        "resource" => "https://api.meta",
        "authorization_servers" => ["https://id.meta"],
        "scopes_supported" => ["read", "write"],
        "resource_documentation" => "https://docs.meta",
        "resource_registration_endpoint" => "https://id.meta/register",
    )
    prm = ProtectedResourceMetadata(JSON.parse(JSON.json(prm_doc)))
    @test prm.resource == "https://api.meta"
    @test prm.scopes_supported == ["read", "write"]
    @test prm.resource_documentation == "https://docs.meta"
    @test prm.resource_registration_endpoint == "https://id.meta/register"
    as_doc = Dict(
        "issuer" => "https://id.meta",
        "authorization_endpoint" => "https://id.meta/authorize",
        "token_endpoint" => "https://id.meta/token",
        "device_authorization_endpoint" => "https://id.meta/device",
        "jwks_uri" => "https://id.meta/jwks",
        "scopes_supported" => ["openid"],
        "response_types_supported" => ["code"],
        "grant_types_supported" => ["authorization_code"],
        "code_challenge_methods_supported" => ["S256"],
        "token_endpoint_auth_methods_supported" => ["client_secret_basic"],
        "token_endpoint_auth_signing_alg_values_supported" => ["RS256"],
        "introspection_endpoint" => "https://id.meta/introspect",
        "revocation_endpoint" => "https://id.meta/revoke",
        "pushed_authorization_request_endpoint" => "https://id.meta/par",
        "backchannel_authentication_endpoint" => "https://id.meta/ciba",
        "end_session_endpoint" => "https://id.meta/logout",
        "mtls_endpoint_aliases" => Dict(
            "token_endpoint" => "https://mtls.id.meta/token",
        ),
        "authorization_response_iss_parameter_supported" => true,
    )
    metadata = AuthorizationServerMetadata(JSON.parse(JSON.json(as_doc)))
    @test metadata.scopes_supported == ["openid"]
    @test metadata.introspection_endpoint == "https://id.meta/introspect"
    @test metadata.revocation_endpoint == "https://id.meta/revoke"
    @test metadata.pushed_authorization_request_endpoint == "https://id.meta/par"
    @test metadata.backchannel_authentication_endpoint == "https://id.meta/ciba"
    @test metadata.end_session_endpoint == "https://id.meta/logout"
    @test metadata.authorization_response_iss_parameter_supported
    @test metadata.mtls_endpoint_aliases["token_endpoint"] == "https://mtls.id.meta/token"
    context = OAuthDiscoveryContext(metadata, prm)
    @test context.scopes_supported == ["read", "write"]
    @test context.jwks_uri == "https://id.meta/jwks"
    @test context.introspection_endpoint == "https://id.meta/introspect"
end

@testset "Private key JWT and DPoP" begin
    metadata_doc = Dict(
        "issuer" => "https://id.jwt",
        "token_endpoint" => "https://id.jwt/token",
        "token_endpoint_auth_methods_supported" => ["private_key_jwt"],
        "token_endpoint_auth_signing_alg_values_supported" => ["RS256"],
        "grant_types_supported" => ["client_credentials"],
    )
    attempts = Ref(0)
    requests = Tuple{HTTP.Headers,String}[]
    proof_payloads = Vector{Dict{String,Any}}()
    mock_http = (
        post = (url; headers=nothing, body="", kwargs...) -> begin
            @test url == "https://id.jwt/token"
            headers isa HTTP.Headers || error("Expected HTTP.Headers")
            attempts[] += 1
            push!(requests, (headers, body))
            dpop_header = HTTP.header(headers, "DPoP")
            parts = split(dpop_header, '.')
            push!(proof_payloads, JSON.parse(String(decode_segment(parts[2]))))
            if attempts[] == 1
                response_headers = HTTP.Headers(["DPoP-Nonce" => "retry-nonce"])
                err_body = JSON.json(Dict("error" => "use_dpop_nonce"))
                return HTTP.Response(400, response_headers, err_body)
            else
                response_headers = HTTP.Headers(["DPoP-Nonce" => "nonce123"])
                return HTTP.Response(200, response_headers, JSON.json(token_doc))
            end
        end,
    )
    rsa_pem = fixture_string("rsa_private.pem")
    priv_auth = PrivateKeyJWTAuth(private_key=rsa_pem, alg=:RS256, kid="kid-123", expires_in=90)
    jwk = Dict(
        "kty" => "EC",
        "crv" => "P-256",
        "x" => "cp-fRlYuifWF9f3bsGBq3t5xueGOdsZ0vFSQRqrdJ2Y",
        "y" => "5iaMGjmGzt5OiwUyK6GaMcMIm-IUrO5YbB0MxouBbew",
    )
    dpop = DPoPAuth(
        private_key = fixture_string("ec_private.pem"),
        public_jwk = jwk,
        kid = "dpop-kid",
    )
    token_doc = Dict(
        "access_token" => "jwt-token",
        "token_type" => "DPoP",
        "expires_in" => 120,
        "cnf" => Dict("jkt" => OAuth.dpop_thumbprint(dpop)),
    )
    config = ConfidentialClientConfig(
        client_id = "machine-client",
        credential = priv_auth,
        scopes = ["read"],
        dpop = dpop,
    )
    metadata = AuthorizationServerMetadata(JSON.parse(JSON.json(metadata_doc)))
    token = request_client_credentials_token(
        metadata,
        config;
        http = mock_http,
        extra_token_params = Dict("audience" => "https://api.example"),
    )
    @test token.access_token == "jwt-token"
    @test token.dpop_jkt == OAuth.dpop_thumbprint(dpop)
    @test token.dpop_nonce == "nonce123"
    @test attempts[] == 2
    @test !haskey(proof_payloads[1], "nonce")
    @test proof_payloads[2]["nonce"] == "retry-nonce"
    headers, body = requests[end]
    @test HTTP.header(headers, "Authorization") == ""
    dpop_header = HTTP.header(headers, "DPoP")
    @test !isempty(dpop_header)
    form_params = Dict{String,String}(HTTP.URIs.queryparams(HTTP.URI("?$body")))
    @test form_params["grant_type"] == "client_credentials"
    @test form_params["client_assertion_type"] == "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
    @test form_params["client_id"] == "machine-client"
    assertion = form_params["client_assertion"]
    parts = split(assertion, '.')
    @test length(parts) == 3
    header = JSON.parse(String(decode_segment(parts[1])))
    payload = JSON.parse(String(decode_segment(parts[2])))
    @test header["alg"] == "RS256"
    @test header["kid"] == "kid-123"
    @test payload["iss"] == "machine-client"
    @test payload["aud"] == "https://id.jwt/token"
    @test haskey(payload, "exp")
    @test haskey(payload, "jti")
    dpop_parts = split(dpop_header, '.')
    dpop_header_json = JSON.parse(String(decode_segment(dpop_parts[1])))
    dpop_claims = JSON.parse(String(decode_segment(dpop_parts[2])))
    @test dpop_header_json["alg"] == "ES256"
    @test dpop_header_json["kid"] == "dpop-kid"
    @test dpop_header_json["typ"] == "dpop+jwt"
    @test dpop_header_json["jwk"] == jwk
    @test dpop_claims["htm"] == "POST"
    @test dpop_claims["htu"] == "https://id.jwt/token"
    @test haskey(dpop_claims, "jti")
end

@testset "DPoP resource requests" begin
    rsa_pem = fixture_string("rsa_private.pem")
    jwk = Dict(
        "kty" => "EC",
        "crv" => "P-256",
        "x" => "cp-fRlYuifWF9f3bsGBq3t5xueGOdsZ0vFSQRqrdJ2Y",
        "y" => "5iaMGjmGzt5OiwUyK6GaMcMIm-IUrO5YbB0MxouBbew",
    )
    dpop = DPoPAuth(
        private_key = fixture_string("ec_private.pem"),
        public_jwk = jwk,
        kid = "dpop-kid",
    )
    config = PublicClientConfig(client_id="client", redirect_uri="https://app.example/callback", dpop=dpop)
    token_doc = Dict(
        "access_token" => "api-token-123",
        "token_type" => "DPoP",
    )
    token = TokenResponse(JSON.parse(JSON.json(token_doc)))
    attempts = Ref(0)
    mock_http = (
        request = (method, url; headers=nothing, body="", kwargs...) -> begin
            attempts[] += 1
            headers isa HTTP.Headers || error("Expected headers")
            auth_header = HTTP.header(headers, "Authorization")
            @test auth_header == "DPoP api-token-123"
            dpop_header = HTTP.header(headers, "DPoP")
            @test !isempty(dpop_header)
            parts = split(dpop_header, '.')
            claims = JSON.parse(String(decode_segment(parts[2])))
            expected_ath = OAuth.base64url(SHA.sha256(codeunits("api-token-123")))
            @test claims["ath"] == expected_ath
            if attempts[] == 1
                headers_resp = HTTP.Headers(["WWW-Authenticate" => "DPoP realm=\"api\", error=\"use_dpop_nonce\"", "DPoP-Nonce" => "nonce-required"])
                return HTTP.Response(401, headers_resp, "")
            else
                @test claims["nonce"] == "nonce-required"
                return HTTP.Response(200, HTTP.Headers(), "")
            end
        end,
    )
    resp = oauth_request(mock_http, "GET", "https://api.example.com/data"; token=token, config=config)
    @test resp.status == 200
    @test attempts[] == 2
end

@testset "Discovery" begin
    prm_doc = Dict(
        "resource" => "https://api.example.com",
        "authorization_servers" => ["https://id.example.com"],
        "scopes_supported" => ["openid", "profile"],
    )
    oas_doc = Dict(
        "issuer" => "https://id.example.com",
        "authorization_endpoint" => "https://id.example.com/auth",
        "token_endpoint" => "https://id.example.com/token",
        "code_challenge_methods_supported" => ["S256"],
    )
    responses = Dict(
        "https://resource.example/.well-known/oauth-protected-resource" => HTTP.Response(200, JSON.json(prm_doc)),
        "https://id.example.com/.well-known/oauth-authorization-server" => HTTP.Response(200, JSON.json(oas_doc)),
    )
    mock_http = (
        get = (url; kwargs...) -> begin
            response = get(responses, url, nothing)
            response === nothing && error("Unexpected GET for $url")
            return response
        end,
        post = (url; kwargs...) -> error("Unexpected POST for $url"),
    )

    prm = fetch_protected_resource_metadata("https://resource.example/.well-known/oauth-protected-resource"; http=mock_http)
    @test prm.resource == "https://api.example.com"
    @test prm.authorization_servers == ["https://id.example.com"]

    # An issuer with a path: RFC 8414 puts the well-known segment before the path,
    # OpenID Connect Discovery after it. Both placements are tried.
    tenant_doc = Dict("issuer" => "https://id.example.com/tenant1",
        "authorization_endpoint" => "https://id.example.com/tenant1/auth",
        "token_endpoint" => "https://id.example.com/tenant1/token")
    function tenant_fetch(served_url; issuer="https://id.example.com/tenant1")
        requested = String[]
        http = (get = (url; kwargs...) -> begin
            push!(requested, url)
            url == served_url ? HTTP.Response(200, JSON.json(tenant_doc)) : HTTP.Response(404, "")
        end,)
        return fetch_authorization_server_metadata(issuer; http), requested
    end
    rfc8414_meta, rfc8414_requests = tenant_fetch("https://id.example.com/.well-known/oauth-authorization-server/tenant1")
    @test rfc8414_meta.token_endpoint == "https://id.example.com/tenant1/token"
    @test rfc8414_requests == ["https://id.example.com/.well-known/oauth-authorization-server/tenant1"]
    @test tenant_fetch("https://id.example.com/tenant1/.well-known/oauth-authorization-server")[1].issuer == "https://id.example.com/tenant1"
    @test tenant_fetch("https://id.example.com/.well-known/openid-configuration/tenant1")[1].issuer == "https://id.example.com/tenant1"
    oidc_meta, oidc_requests = tenant_fetch("https://id.example.com/tenant1/.well-known/openid-configuration"; issuer="https://id.example.com/tenant1/")
    @test oidc_meta.issuer == "https://id.example.com/tenant1"
    @test oidc_requests == [
        "https://id.example.com/.well-known/oauth-authorization-server/tenant1",
        "https://id.example.com/tenant1/.well-known/oauth-authorization-server",
        "https://id.example.com/.well-known/openid-configuration/tenant1",
        "https://id.example.com/tenant1/.well-known/openid-configuration",
    ]
    # the document must still name the issuer that was asked for
    other_tenant = try
        fetch_authorization_server_metadata("https://id.example.com/tenant2";
            http=(get = (url; kwargs...) -> HTTP.Response(200, JSON.json(tenant_doc)),))
    catch err
        err
    end
    @test other_tenant isa OAuthError && other_tenant.code == :metadata_error
    # an issuer without a path keeps its two URLs
    @test OAuth.authorization_server_metadata_urls("https://id.example.com", HTTP.URI("https://id.example.com")) == [
        "https://id.example.com/.well-known/oauth-authorization-server",
        "https://id.example.com/.well-known/openid-configuration",
    ]
    @test OAuth.authorization_server_metadata_urls("https://id.example.com:8443/a/b", HTTP.URI("https://id.example.com:8443/a/b"))[1] ==
        "https://id.example.com:8443/.well-known/oauth-authorization-server/a/b"

    issuer = select_authorization_server(prm)
    @test issuer == "https://id.example.com"

    metadata = fetch_authorization_server_metadata(issuer; http=mock_http)
    @test metadata.authorization_endpoint == "https://id.example.com/auth"
end

@testset "PAR and JAR" begin
    resource_doc = Dict(
        "authorization_servers" => ["https://id.par"],
        "resource" => "https://api.par",
    )
    auth_doc = Dict(
        "issuer" => "https://id.par",
        "authorization_endpoint" => "https://id.par/authorize",
        "token_endpoint" => "https://id.par/token",
        "code_challenge_methods_supported" => ["S256"],
        "grant_types_supported" => ["authorization_code"],
        "pushed_authorization_request_endpoint" => "https://id.par/par",
        "request_parameter_supported" => true,
        "request_uri_parameter_supported" => true,
        "require_pushed_authorization_requests" => true,
        "request_object_signing_alg_values_supported" => ["RS256"],
    )
    resource_meta = ProtectedResourceMetadata(JSON.parse(JSON.json(resource_doc)))
    auth_meta = AuthorizationServerMetadata(JSON.parse(JSON.json(auth_doc)))
    rsa_pem = fixture_string("rsa_private.pem")
    signer = RequestObjectSigner(private_key=rsa_pem, alg=:RS256, kid="req-kid")
    config = PublicClientConfig(
        client_id = "public-client",
        redirect_uri = "https://app.example/callback",
        request_object_signer = signer,
        use_par = false,
    )
    verifier = PKCEVerifier(repeat("b", OAuth.PKCE_VERIFIER_MIN))
    captures = Vector{Vector{Pair{String,String}}}()
    mock_http = (
        post = (url; headers=nothing, body="", kwargs...) -> begin
            @test url == "https://id.par/par"
            pairs = Pair{String,String}[]
            for (k, v) in HTTP.URIs.queryparams(HTTP.URI("?$body"))
                push!(pairs, String(k) => String(v))
            end
            push!(captures, pairs)
            response = Dict("request_uri" => "urn:ietf:params:oauth:request_uri:abc123", "expires_in" => 90)
            return HTTP.Response(201, HTTP.Headers(), JSON.json(response))
        end,
    )
    session = OAuth.prepare_pkce_session(
        auth_meta,
        resource_meta,
        config;
        state = "fixed-state",
        verifier = verifier,
        open_browser = false,
        wait = false,
        browser_command = nothing,
        extra_authorize_params = Dict{String,String}(),
        verbose = false,
        redirect_uri = config.redirect_uri,
        start_listener = false,
        listener_host = OAuth.DEFAULT_LOOPBACK_HOST,
        listener_port = OAuth.DEFAULT_LOOPBACK_PORT,
        listener_path = OAuth.DEFAULT_LOOPBACK_PATH,
        discovery_context = OAuth.OAuthDiscoveryContext(auth_meta, resource_meta),
        http = mock_http,
    )
    @test occursin("request_uri=urn%3Aietf%3Aparams%3Aoauth%3Arequest_uri%3Aabc123", session.authorization_url)
    @test session.client_config.resources == ["https://api.par"]
    @test length(captures) == 1
    sent = Dict(captures[1])
    @test haskey(sent, "client_id")
    @test haskey(sent, "request")
    @test !haskey(sent, "redirect_uri")
    jwt = sent["request"]
    parts = split(jwt, '.')
    payload = JSON.parse(String(decode_segment(parts[2])))
    @test payload["redirect_uri"] == "https://app.example/callback"
    @test payload["resource"] == ["https://api.par"]
    @test payload["state"] == "fixed-state"
end

mutable struct PKCETestRNG <: AbstractRNG
    calls::Int
end

function Random.rand(rng::PKCETestRNG, ::Type{UInt8}, bytes::Integer)
    rng.calls += 1
    rng.calls == 1 || error("PKCE generation must not retry a fixed-length encoding")
    return zeros(UInt8, bytes)
end

@testset "PKCE utilities" begin
    verifier = generate_pkce_verifier()
    @test OAuth.PKCE_VERIFIER_MIN <= length(verifier.verifier) <= OAuth.PKCE_VERIFIER_MAX
    challenge = pkce_challenge(verifier)
    @test !isempty(challenge)
    bad = "short"
    @test_throws ArgumentError pkce_challenge(bad)
    for bytes in 32:96
        rng = PKCETestRNG(0)
        value = generate_pkce_verifier(; bytes, rng).verifier
        @test ncodeunits(value) == cld(4bytes, 3)
        @test OAuth.valid_pkce_value(value)
        @test rng.calls == 1
    end
    for bytes in (-1, 0, 1, 31, 97, typemax(Int))
        rng = PKCETestRNG(0)
        @test_throws ArgumentError generate_pkce_verifier(; bytes, rng)
        @test rng.calls == 0
    end
end

@testset "Authorization flow helpers" begin
    prm_doc = Dict(
        "authorization_servers" => ["https://id.example.org"],
    )
    oas_doc = Dict(
        "issuer" => "https://id.example.org",
        "authorization_endpoint" => "https://id.example.org/authorize",
        "token_endpoint" => "https://id.example.org/token",
        "code_challenge_methods_supported" => ["S256"],
    )
    token_doc = Dict(
        "access_token" => "token123",
        "token_type" => "Bearer",
        "expires_in" => 60.0,
        "refresh_token" => "refresh-abc",
    )
    responses = Dict(
        "https://prm.example/.well-known/oauth-protected-resource" => HTTP.Response(200, JSON.json(prm_doc)),
        "https://id.example.org/.well-known/oauth-authorization-server" => HTTP.Response(200, JSON.json(oas_doc)),
        "https://id.example.org/token" => HTTP.Response(200, JSON.json(token_doc)),
    )
    mock_http = (
        get = (url; kwargs...) -> begin
            response = get(responses, url, nothing)
            response === nothing && error("Unexpected GET for $url")
            return response
        end,
        post = (url; headers=nothing, body="", kwargs...) -> begin
            response = get(responses, url, nothing)
            response === nothing && error("Unexpected POST for $url")
            return response
        end,
    )

    store = OAuth.InMemoryRefreshTokenStore()
    config = PublicClientConfig(client_id="client", redirect_uri="https://app.example/callback", scopes=["openid", "profile"], refresh_token_store=store)
    session = start_pkce_authorization("https://prm.example/.well-known/oauth-protected-resource", config; http=mock_http, open_browser=false, start_listener=false)
    @test occursin("response_type=code", session.authorization_url)
    @test session.verifier isa PKCEVerifier
    @test session.listener === nothing
    @test session.redirect_uri == "https://app.example/callback"
    @test session.discovery !== nothing
    @test session.discovery.authorization_server.issuer == "https://id.example.org"

    metadata = session.authorization_server
    token = exchange_code_for_token(metadata, session.client_config, "code123", session.verifier; http=mock_http)
    @test token.access_token == "token123"
    @test token.token_type == "Bearer"
    @test token.expires_at !== nothing
    @test OAuth.load_refresh_token(config) == "refresh-abc"

    session2 = start_pkce_authorization_from_issuer(
        "https://id.example.org",
        config;
        http=mock_http,
        open_browser=false,
        start_listener=false,
        extra_authorize_params=Dict("audience" => "https://api.example.com"),
    )
    @test session2.listener === nothing
    @test session2.resource === nothing
    @test occursin("audience", session2.authorization_url)
    @test session2.discovery !== nothing
    @test session2.discovery.authorization_server.issuer == "https://id.example.org"

    prm_scoped = Dict(
        "authorization_servers" => ["https://id.example.org"],
        "scopes_supported" => ["resource.read"],
    )
    oas_scoped = Dict(
        "issuer" => "https://id.example.org",
        "authorization_endpoint" => "https://id.example.org/authorize",
        "token_endpoint" => "https://id.example.org/token",
        "code_challenge_methods_supported" => ["S256"],
    )
    scoped_responses = Dict(
        "https://scoped.example/.well-known/oauth-protected-resource" => HTTP.Response(200, JSON.json(prm_scoped)),
        "https://id.example.org/.well-known/oauth-authorization-server" => HTTP.Response(200, JSON.json(oas_scoped)),
    )
    mock_scoped = (
        get = (url; kwargs...) -> begin
            response = get(scoped_responses, url, nothing)
            response === nothing && error("Unexpected GET for $url")
            return response
        end,
        post = (url; headers=nothing, body="", kwargs...) -> begin
            response = get(scoped_responses, url, nothing)
            response === nothing && error("Unexpected POST for $url")
            return response
        end,
    )
    config_scopeless = PublicClientConfig(client_id="client-scope", redirect_uri="https://app.example/callback", scopes=String[])
    session_scoped = start_pkce_authorization("https://scoped.example/.well-known/oauth-protected-resource", config_scopeless; http=mock_scoped, open_browser=false, start_listener=false)
    @test session_scoped.client_config.scopes == ["resource.read"]
    @test occursin("scope=resource.read", session_scoped.authorization_url)
    @test session_scoped.discovery !== nothing
    @test session_scoped.discovery.scopes_supported == ["resource.read"]
end

@testset "Resource propagation" begin
    metadata_doc = Dict(
        "issuer" => "https://id.resource",
        "token_endpoint" => "https://id.resource/token",
        "device_authorization_endpoint" => "https://id.resource/device",
        "code_challenge_methods_supported" => ["S256"],
    )
    metadata = AuthorizationServerMetadata(JSON.parse(JSON.json(metadata_doc)))
    auth_details = Any[Dict("type" => "payment", "actions" => ["initiate"])]
    config = PublicClientConfig(
        client_id = "resource-client",
        redirect_uri = "https://app.example/callback",
        resources = ["https://api.primary"],
        authorization_details = auth_details,
    )
    verifier = PKCEVerifier(repeat("c", OAuth.PKCE_VERIFIER_MIN))
    bodies = Vector{Vector{Pair{String,String}}}()
    mock_http = (
        post = (url; headers=nothing, body="", kwargs...) -> begin
            pairs = Pair{String,String}[]
            for (k, v) in HTTP.URIs.queryparams(HTTP.URI("?$body"))
                push!(pairs, String(k) => String(v))
            end
            push!(bodies, pairs)
            resp_headers = HTTP.Headers(["DPoP-Nonce" => "next-nonce"])
            token_doc = Dict("access_token" => "abc", "token_type" => "Bearer")
            return HTTP.Response(200, resp_headers, JSON.json(token_doc))
        end,
    )
    _ = exchange_code_for_token(metadata, config, "code-123", verifier; http=mock_http)
    params = Dict(bodies[end])
    details_param = HTTP.unescapeuri(params["authorization_details"])
    @test occursin("payment", details_param)
    resource_values = [pair.second for pair in bodies[end] if pair.first == "resource"]
    @test resource_values == ["https://api.primary"]
    override_http = (
        post = (url; headers=nothing, body="", kwargs...) -> begin
            pairs = Pair{String,String}[]
            for (k, v) in HTTP.URIs.queryparams(HTTP.URI("?$body"))
                push!(pairs, String(k) => String(v))
            end
            push!(bodies, pairs)
            token_doc = Dict("access_token" => "def", "token_type" => "Bearer")
            return HTTP.Response(200, HTTP.Headers(), JSON.json(token_doc))
        end,
    )
    _ = exchange_code_for_token(metadata, config, "code-override", verifier; http=override_http, extra_params=Dict("resource" => "https://override"))
    override_values = [pair.second for pair in bodies[end] if pair.first == "resource"]
    @test override_values == ["https://override"]
    client_config = ConfidentialClientConfig(client_id="machine", client_secret="secret", scopes=["scope"], resources=String[])
    resource_doc = Dict("authorization_servers" => ["https://id.resource"], "resource" => "https://api.secondary")
    resource_meta = ProtectedResourceMetadata(JSON.parse(JSON.json(resource_doc)))
    cc_bodies = Vector{Vector{Pair{String,String}}}()
    cc_http = (
        post = (url; headers=nothing, body="", kwargs...) -> begin
            pairs = Pair{String,String}[]
            for (k, v) in HTTP.URIs.queryparams(HTTP.URI("?$body"))
                push!(pairs, String(k) => String(v))
            end
            push!(cc_bodies, pairs)
            token_doc = Dict("access_token" => "ghi", "token_type" => "Bearer")
            return HTTP.Response(200, HTTP.Headers(), JSON.json(token_doc))
        end,
    )
    _ = request_client_credentials_token(metadata, client_config; http=cc_http, resource_metadata=resource_meta)
    cc_resources = [pair.second for pair in cc_bodies[end] if pair.first == "resource"]
    @test cc_resources == ["https://api.secondary"]
    device_bodies = Vector{Vector{Pair{String,String}}}()
    device_http = (
        post = (url; headers=nothing, body="", kwargs...) -> begin
            pairs = Pair{String,String}[]
            for (k, v) in HTTP.URIs.queryparams(HTTP.URI("?$body"))
                push!(pairs, String(k) => String(v))
            end
            push!(device_bodies, pairs)
            response = Dict(
                "device_code" => "device123",
                "user_code" => "ABCD",
                "verification_uri" => "https://verify.example",
                "expires_in" => 600,
            )
            return HTTP.Response(200, HTTP.Headers(), JSON.json(response))
        end,
    )
    device_config = PublicClientConfig(client_id="device-client", resources=String[])
    device = start_device_authorization(metadata, device_config; http=device_http, resource_metadata=resource_meta)
    @test device.device_code == "device123"
    device_resources = [pair.second for pair in device_bodies[end] if pair.first == "resource"]
    @test device_resources == ["https://api.secondary"]
end

@testset "Metadata discovery helpers" begin
    prm_doc = Dict(
        "authorization_servers" => ["https://id.discovery"],
        "scopes_supported" => ["read:all"],
    )
    oas_doc = Dict(
        "issuer" => "https://id.discovery",
        "authorization_endpoint" => "https://id.discovery/authorize",
        "token_endpoint" => "https://id.discovery/token",
        "jwks_uri" => "https://id.discovery/jwks",
        "introspection_endpoint" => "https://id.discovery/introspect",
        "revocation_endpoint" => "https://id.discovery/revoke",
        "scopes_supported" => ["read:all"],
        "code_challenge_methods_supported" => ["S256"],
    )
    responses = Dict(
        "https://resource.discovery/.well-known/oauth-protected-resource" => HTTP.Response(200, JSON.json(prm_doc)),
        "https://id.discovery/.well-known/oauth-authorization-server" => HTTP.Response(200, JSON.json(oas_doc)),
        "https://id.discovery/.well-known/openid-configuration" => HTTP.Response(404, ""),
    )
    mock_http = (
        get = (url; kwargs...) -> begin
            response = get(responses, url, nothing)
            response === nothing && error("Unexpected GET for $url")
            return response
        end,
    )
    ctx = OAuth.discover_oauth_metadata("https://resource.discovery/.well-known/oauth-protected-resource"; http=mock_http)
    @test ctx.resource !== nothing
    @test ctx.resource.authorization_servers == ["https://id.discovery"]
    @test ctx.scopes_supported == ["read:all"]
    @test ctx.jwks_uri == "https://id.discovery/jwks"
    @test ctx.introspection_endpoint == "https://id.discovery/introspect"
    ctx2 = OAuth.discover_oauth_metadata_from_issuer("https://id.discovery"; http=mock_http)
    @test ctx2.resource === nothing
    @test ctx2.authorization_server.issuer == "https://id.discovery"
    @test ctx2.scopes_supported == ["read:all"]
end

@testset "PKCE refresh tokens" begin
    metadata_doc = Dict(
        "issuer" => "https://id.refresh",
        "token_endpoint" => "https://id.refresh/token",
    )
    auth_meta = AuthorizationServerMetadata(JSON.parse(JSON.json(metadata_doc)))
    store = OAuth.InMemoryRefreshTokenStore()
    config = PublicClientConfig(client_id="client-refresh", redirect_uri="https://app.example/callback", refresh_token_store=store)
    OAuth.save_refresh_token!(config, "refresh-old")
    token_doc = Dict(
        "access_token" => "refreshed-token",
        "token_type" => "Bearer",
        "expires_in" => 180.75,
        "refresh_token" => "refresh-new",
    )
    captured = Ref{String}()
    mock_http = (
        post = (url; headers=nothing, body="", kwargs...) -> begin
            @test url == "https://id.refresh/token"
            captured[] = body
            return HTTP.Response(200, JSON.json(token_doc))
        end,
    )
    token = OAuth.refresh_pkce_token(auth_meta, config; http=mock_http)
    params = Dict{String,String}(HTTP.URIs.queryparams(HTTP.URI("?" * captured[])))
    @test params["grant_type"] == "refresh_token"
    @test params["refresh_token"] == "refresh-old"
    @test token.access_token == "refreshed-token"
    @test OAuth.load_refresh_token(config) == "refresh-new"

    meta_responses = Dict(
        "https://id.refresh/.well-known/oauth-authorization-server" => HTTP.Response(200, JSON.json(metadata_doc)),
        "https://id.refresh/token" => HTTP.Response(200, JSON.json(token_doc)),
    )
    mock_http_meta = (
        get = (url; kwargs...) -> begin
            response = get(meta_responses, url, nothing)
            response === nothing && error("Unexpected GET for $url")
            return response
        end,
        post = (url; headers=nothing, body="", kwargs...) -> begin
            response = get(meta_responses, url, nothing)
            response === nothing && error("Unexpected POST for $url")
            return response
        end,
    )
    result_meta = OAuth.refresh_pkce_token_from_issuer("https://id.refresh", config; http=mock_http_meta)
    @test result_meta.token.access_token == "refreshed-token"
    @test result_meta.discovery.authorization_server.issuer == "https://id.refresh"

    prm_refresh = Dict("authorization_servers" => ["https://id.refresh"], "scopes_supported" => ["offline_access"])
    resource_responses = Dict(
        "https://api.refresh/.well-known/oauth-protected-resource" => HTTP.Response(200, JSON.json(prm_refresh)),
        "https://id.refresh/.well-known/oauth-authorization-server" => HTTP.Response(200, JSON.json(metadata_doc)),
        "https://id.refresh/token" => HTTP.Response(200, JSON.json(token_doc)),
    )
    mock_http_resource = (
        get = (url; kwargs...) -> begin
            response = get(resource_responses, url, nothing)
            response === nothing && error("Unexpected GET for $url")
            return response
        end,
        post = (url; headers=nothing, body="", kwargs...) -> begin
            response = get(resource_responses, url, nothing)
            response === nothing && error("Unexpected POST for $url")
            return response
        end,
    )
    result_resource = OAuth.refresh_pkce_token("https://api.refresh/.well-known/oauth-protected-resource", config; http=mock_http_resource)
    @test result_resource.token.access_token == "refreshed-token"
    @test result_resource.discovery.scopes_supported == ["offline_access"]

    store2 = OAuth.InMemoryRefreshTokenStore()
    config2 = PublicClientConfig(client_id="client-refresh", redirect_uri="https://app.example/callback", refresh_token_store=store2)
    OAuth.save_refresh_token!(config2, "stale-refresh")
    mock_http_fail = (
        post = (url; headers=nothing, body="", kwargs...) -> begin
            @test url == "https://id.refresh/token"
            error_doc = Dict("error" => "invalid_grant", "error_description" => "token expired")
            return HTTP.Response(400, JSON.json(error_doc))
        end,
    )
    err = try
        OAuth.refresh_pkce_token(auth_meta, config2; http=mock_http_fail)
        nothing
    catch e
        e
    end
    @test err isa OAuthError
    err isa OAuthError && @test err.code == :invalid_grant
    @test OAuth.load_refresh_token(config2) === nothing
end

@testset "Concurrent refreshes through one store redeem the token once" begin
    auth_meta = AuthorizationServerMetadata(JSON.parse(JSON.json(Dict(
        "issuer" => "https://id.refresh", "token_endpoint" => "https://id.refresh/token"))))
    # token endpoint that rotates refresh tokens and revokes the session when a used one comes back
    function rotating_server()
        lk = ReentrantLock()
        state = (current = Ref("rt1"), gen = Ref(1), posts = Ref(0))
        post = (url; headers=nothing, body="", kwargs...) -> begin
            sleep(0.1)
            form = Dict{String,String}(HTTP.URIs.queryparams(HTTP.URI("?" * body)))
            lock(lk) do
                state.posts[] += 1
                if form["refresh_token"] == state.current[]
                    state.gen[] += 1
                    state.current[] = "rt$(state.gen[])"
                    return HTTP.Response(200, JSON.json(Dict("access_token" => "at$(state.gen[])", "token_type" => "Bearer",
                        "expires_in" => 3600, "refresh_token" => state.current[])))
                end
                state.current[] = "revoked"
                return HTTP.Response(400, JSON.json(Dict("error" => "invalid_grant")))
            end
        end
        return (post = post,), state
    end
    mktempdir() do dir
        held = Ref{Union{Nothing,String}}(nothing)
        stores = [
            InMemoryRefreshTokenStore(),
            CallbackRefreshTokenStore(load = _ -> held[], save = (_, t) -> (held[] = t), clear = _ -> (held[] = nothing)),
            FileBasedRefreshTokenStore(joinpath(dir, "token.json"); permissions=nothing),
        ]
        for store in stores
            config = PublicClientConfig(client_id="c", redirect_uri="https://app.example/cb", refresh_token_store=store)
            OAuth.save_refresh_token!(config, "rt1")
            http, server = rotating_server()
            tasks = [Threads.@spawn OAuth.refresh_pkce_token(auth_meta, config; http) for _ in 1:8]
            outcomes = [try fetch(t).access_token catch e; e end for t in tasks]
            @test server.posts[] == 1
            @test outcomes == fill("at2", 8)
            @test OAuth.load_refresh_token(config) == "rt2"
            @test server.current[] == "rt2"
            # a caller that starts after that refresh finished makes its own request
            @test OAuth.refresh_pkce_token(auth_meta, config; http).access_token == "at3"
            @test server.posts[] == 2
            # a rejected stale token leaves the newer stored token in place
            err = try
                OAuth.refresh_pkce_token(auth_meta, config; http, refresh_token="rt1")
            catch e
                e
            end
            @test err isa OAuthError && err.code == :invalid_grant
            @test OAuth.load_refresh_token(config) == "rt3"
        end
    end
end

@testset "load_or_refresh_token file-store locking" begin
    mktempdir() do dir
        path = joinpath(dir, "token.json")
        store = FileBasedRefreshTokenStore(path; permissions=nothing)
        config = PublicClientConfig(
            client_id="client-refresh-lock",
            redirect_uri="https://app.example/callback",
            refresh_token_store=store,
        )
        metadata_doc = Dict(
            "issuer" => "https://id.refresh",
            "token_endpoint" => "https://id.refresh/token",
        )
        auth_meta = AuthorizationServerMetadata(JSON.parse(JSON.json(metadata_doc)))

        expired_doc = Dict(
            "access_token" => "expired-token",
            "token_type" => "Bearer",
            "refresh_token" => "refresh-old",
            "expires_at" => "2000-01-01T00:00:00",
        )
        OAuth.save_token_response!(config, TokenResponse(JSON.parse(JSON.json(expired_doc))))

        post_count = Base.Threads.Atomic{Int}(0)
        token_doc = Dict(
            "access_token" => "fresh-token",
            "token_type" => "Bearer",
            "refresh_token" => "refresh-new",
            "expires_in" => 3600,
        )
        mock_http = (
            post = (url; headers=nothing, body="", kwargs...) -> begin
                @test url == "https://id.refresh/token"
                Base.Threads.atomic_add!(post_count, 1)
                sleep(0.2)
                return HTTP.Response(200, JSON.json(token_doc))
            end,
        )

        t1 = @async OAuth.load_or_refresh_token(auth_meta, config; http=mock_http)
        t2 = @async OAuth.load_or_refresh_token(auth_meta, config; http=mock_http)
        token1 = fetch(t1)
        token2 = fetch(t2)

        @test token1.access_token == "fresh-token"
        @test token2.access_token == "fresh-token"
        @test post_count[] == 1
        @test OAuth.load_refresh_token(config) == "refresh-new"
    end
end

@testset "Client credentials flow" begin
    metadata_doc = Dict(
        "issuer" => "https://id.m2m",
        "token_endpoint" => "https://id.m2m/token",
        "scopes_supported" => ["default.scope"],
    )
    token_doc = Dict(
        "access_token" => "machine-token",
        "token_type" => "Bearer",
        "expires_in" => 120,
        "scope" => "scope1 scope2",
    )
    get_responses = Dict(
        "https://id.m2m/.well-known/oauth-authorization-server" => HTTP.Response(200, JSON.json(metadata_doc)),
    )
    post_calls = Ref{Tuple{HTTP.Headers,String}}()
    mock_http_basic = (
        get = (url; kwargs...) -> begin
            response = get(get_responses, url, nothing)
            response === nothing && error("Unexpected GET for $url")
            return response
        end,
        post = (url; headers=nothing, body="", kwargs...) -> begin
            @test url == "https://id.m2m/token"
            headers isa HTTP.Headers || error("Expected HTTP.Headers")
            post_calls[] = (headers, body)
            return HTTP.Response(200, JSON.json(token_doc))
        end,
    )

    config_basic = ConfidentialClientConfig(
        client_id = "machine",
        client_secret = "secret",
        scopes = ["scope1", "scope2"],
    )
    result_basic = request_client_credentials_token_from_issuer(
        "https://id.m2m",
        config_basic;
        http=mock_http_basic,
        extra_token_params=Dict("audience" => "https://api.example.com"),
    )
    @test result_basic.token.access_token == "machine-token"
    @test result_basic.discovery.authorization_server.issuer == "https://id.m2m"
    @test result_basic.discovery.scopes_supported == ["default.scope"]
    headers, body = post_calls[]
    auth_header = HTTP.header(headers, "Authorization")
    expected_basic = "Basic " * Base64.base64encode("machine:secret")
    @test auth_header == expected_basic
    params = Dict{String,String}(HTTP.URIs.queryparams(HTTP.URI("?$body")))
    @test params["grant_type"] == "client_credentials"
    @test params["scope"] == "scope1 scope2"
    @test params["audience"] == "https://api.example.com"
    @test !haskey(params, "client_secret")
    @test !haskey(params, "client_id")
    @test occursin("scope1+scope2", body)

    prm_doc = Dict(
        "authorization_servers" => ["https://id.service"],
        "scopes_supported" => ["resource.read"],
    )
    auth_server_doc = Dict(
        "issuer" => "https://id.service",
        "token_endpoint" => "https://id.service/token",
    )
    token_doc2 = Dict(
        "access_token" => "post-token",
        "token_type" => "Bearer",
        "expires_in" => 90,
    )
    responses_get2 = Dict(
        "https://resource.example/.well-known/oauth-protected-resource" => HTTP.Response(200, JSON.json(prm_doc)),
        "https://id.service/.well-known/oauth-authorization-server" => HTTP.Response(200, JSON.json(auth_server_doc)),
    )
    post_calls2 = Ref{Tuple{HTTP.Headers,String}}()
    mock_http_post = (
        get = (url; kwargs...) -> begin
            response = get(responses_get2, url, nothing)
            response === nothing && error("Unexpected GET for $url")
            return response
        end,
        post = (url; headers=nothing, body="", kwargs...) -> begin
            @test url == "https://id.service/token"
            headers isa HTTP.Headers || error("Expected HTTP.Headers")
            post_calls2[] = (headers, body)
            return HTTP.Response(200, JSON.json(token_doc2))
        end,
    )

    config_post = ConfidentialClientConfig(
        client_id = "device",
        client_secret = "device-secret",
        scopes = String[],
        additional_parameters = Dict("resource" => "https://api.service"),
        token_endpoint_auth_method = :client_secret_post,
    )

    result_post = request_client_credentials_token(
        "https://resource.example/.well-known/oauth-protected-resource",
        config_post;
        http=mock_http_post,
        extra_token_params=Dict("audience" => "https://api.service"),
    )
    @test result_post.token.access_token == "post-token"
    @test result_post.resource.authorization_servers == ["https://id.service"]
    headers2, body2 = post_calls2[]
    @test HTTP.header(headers2, "Authorization") == ""
    params2 = Dict{String,String}(HTTP.URIs.queryparams(HTTP.URI("?$body2")))
    @test params2["grant_type"] == "client_credentials"
    @test params2["client_id"] == "device"
    @test params2["client_secret"] == "device-secret"
    @test params2["resource"] == "https://api.service"
    @test params2["audience"] == "https://api.service"
    @test params2["scope"] == "resource.read"
    @test result_post.discovery.resource !== nothing
    @test result_post.discovery.scopes_supported == ["resource.read"]

    token_doc3 = Dict(
        "access_token" => "encoded-token",
        "token_type" => "Bearer",
    )
    post_calls3 = Ref{Tuple{HTTP.Headers,String}}()
    encoded_metadata_doc = Dict(
        "issuer" => "https://id.encoded",
        "token_endpoint" => "https://id.encoded/token",
        "token_endpoint_auth_methods_supported" => ["client_secret_basic"],
    )
    mock_http_basic_encoded = (
        get = (url; kwargs...) -> begin
            @test url == "https://id.encoded/.well-known/oauth-authorization-server"
            return HTTP.Response(200, JSON.json(encoded_metadata_doc))
        end,
        post = (url; headers=nothing, body="", kwargs...) -> begin
            @test url == "https://id.encoded/token"
            headers isa HTTP.Headers || error("Expected HTTP.Headers")
            post_calls3[] = (headers, body)
            return HTTP.Response(200, JSON.json(token_doc3))
        end,
    )

    config_basic_encoded = ConfidentialClientConfig(
        client_id = "machine:id",
        client_secret = "s ec@ret",
        scopes = String[],
    )
    result_encoded = request_client_credentials_token_from_issuer(
        "https://id.encoded",
        config_basic_encoded;
        http=mock_http_basic_encoded,
    )
    @test result_encoded.token.access_token == "encoded-token"
    headers3, body3 = post_calls3[]
    auth_header3 = HTTP.header(headers3, "Authorization")
    function form_escape_test(str)
        return replace(HTTP.escapeuri(str), "%20" => "+")
    end
    expected_credentials = string(form_escape_test("machine:id"), ":", form_escape_test("s ec@ret"))
    expected_header = "Basic " * Base64.base64encode(expected_credentials)
    @test auth_header3 == expected_header
    @test body3 == "grant_type=client_credentials"

    jwt_metadata_doc = Dict(
        "issuer" => "https://id.jwt",
        "token_endpoint" => "https://id.jwt/token",
        "token_endpoint_auth_methods_supported" => ["client_secret_jwt"],
        "token_endpoint_auth_signing_alg_values_supported" => ["HS384"],
    )
    jwt_responses = Dict(
        "https://id.jwt/.well-known/oauth-authorization-server" => HTTP.Response(200, JSON.json(jwt_metadata_doc)),
        "https://id.jwt/token" => HTTP.Response(200, JSON.json(token_doc)),
    )
    captured_jwt = Ref{String}()
    mock_http_jwt = (
        get = (url; kwargs...) -> begin
            response = get(jwt_responses, url, nothing)
            response === nothing && error("Unexpected GET for $url")
            return response
        end,
        post = (url; headers=nothing, body="", kwargs...) -> begin
            @test url == "https://id.jwt/token"
            captured_jwt[] = body
            return HTTP.Response(200, JSON.json(token_doc))
        end,
    )
    jwt_auth = OAuth.ClientSecretJWTAuth("super-secret"; alg=:HS384)
    config_jwt = ConfidentialClientConfig(client_id="jwt-client", credential=jwt_auth, scopes=["scope-jwt"])
    result_jwt = request_client_credentials_token_from_issuer(
        "https://id.jwt",
        config_jwt;
        http=mock_http_jwt,
    )
    @test result_jwt.token.access_token == "machine-token"
    params_jwt = Dict{String,String}(HTTP.URIs.queryparams(HTTP.URI("?" * captured_jwt[])))
    @test params_jwt["client_assertion_type"] == "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
    @test params_jwt["scope"] == "scope-jwt"
    assertion = params_jwt["client_assertion"]
    segments = split(assertion, '.')
    @test length(segments) == 3
    header_doc = JSON.parse(String(decode_segment(segments[1])))
    payload_doc = JSON.parse(String(decode_segment(segments[2])))
    @test header_doc["alg"] == "HS384"
    @test payload_doc["iss"] == "jwt-client"
    @test payload_doc["sub"] == "jwt-client"

    tls_metadata_doc = Dict(
        "issuer" => "https://id.mtls",
        "token_endpoint" => "https://id.mtls/token",
        "token_endpoint_auth_methods_supported" => ["self_signed_tls_client_auth"],
    )
    tls_metadata = AuthorizationServerMetadata(JSON.parse(JSON.json(tls_metadata_doc)))
    tls_body = Ref{String}()
    tls_http = (
        post = (url; headers=nothing, body="", sslconfig=nothing, kwargs...) -> begin
            @test url == "https://id.mtls/token"
            @test sslconfig == :mtls
            tls_body[] = body
            return HTTP.Response(200, JSON.json(token_doc))
        end,
    )
    tls_config = ConfidentialClientConfig(
        client_id = "mtls-client",
        credential = TLSClientAuth(:mtls; method=:self_signed_tls_client_auth),
        scopes = ["api.read"],
    )
    tls_token = request_client_credentials_token(tls_metadata, tls_config; http=tls_http)
    @test tls_token.access_token == "machine-token"
    tls_params = Dict{String,String}(HTTP.URIs.queryparams(HTTP.URI("?" * tls_body[])))
    @test tls_params["client_id"] == "mtls-client"
end

@testset "Device authorization flow" begin
    metadata_doc = Dict(
        "issuer" => "https://id.device",
        "token_endpoint" => "https://id.device/token",
        "device_authorization_endpoint" => "https://id.device/device",
        "scopes_supported" => ["user.read"],
    )
    metadata = AuthorizationServerMetadata(JSON.parse(JSON.json(metadata_doc)))
    device_body = Ref{String}()
    mock_device_http = (
        post = (url; headers=nothing, body="", kwargs...) -> begin
            @test url == "https://id.device/device"
            device_body[] = body
            response_doc = Dict(
                "device_code" => "dev-code",
                "user_code" => "ABCD-EFGH",
                "verification_uri" => "https://verify.example",
                "expires_in" => 600,
                "interval" => 0,
            )
            return HTTP.Response(200, JSON.json(response_doc))
        end,
    )
    public_config = PublicClientConfig(client_id="device-app", scopes=["user.read"])
    device = start_device_authorization(metadata, public_config; http=mock_device_http)
    @test device.device_code == "dev-code"
    params = Dict{String,String}(HTTP.URIs.queryparams(HTTP.URI("?" * device_body[])))
    @test params["client_id"] == "device-app"
    @test params["scope"] == "user.read"

    poll_calls = Ref(0)
    poll_http = (
        post = (url; headers=nothing, body="", kwargs...) -> begin
            poll_calls[] += 1
            if poll_calls[] == 1
                return HTTP.Response(400, JSON.json(Dict("error" => "authorization_pending")))
            elseif poll_calls[] == 2
                return HTTP.Response(400, JSON.json(Dict("error" => "slow_down")))
            else
                response_headers = HTTP.Headers(["DPoP-Nonce" => "nonce-value"])
                token_doc = Dict(
                    "access_token" => "device-token",
                    "token_type" => "Bearer",
                    "refresh_token" => "device-refresh",
                )
                return HTTP.Response(200, response_headers, JSON.json(token_doc))
            end
        end,
    )
    sleeps = Float64[]
    store = InMemoryRefreshTokenStore()
    poll_config = PublicClientConfig(client_id="device-app", refresh_token_store=store)
    token = poll_device_authorization_token(metadata, poll_config, device; http=poll_http, sleep_function = x -> push!(sleeps, x))
    @test token.access_token == "device-token"
    @test OAuth.load_refresh_token(poll_config) == "device-refresh"
    @test sleeps == [1.0, 6.0]

    conf_headers = Ref{String}()
    mock_conf_http = (
        post = (url; headers=nothing, body="", kwargs...) -> begin
            conf_headers[] = HTTP.header(headers, "Authorization")
            response_doc = Dict(
                "device_code" => "conf-code",
                "user_code" => "JKLM-NOPQ",
                "verification_uri" => "https://verify.example",
                "expires_in" => 600,
                "interval" => 0,
            )
            return HTTP.Response(200, JSON.json(response_doc))
        end,
    )
    conf_config = ConfidentialClientConfig(client_id="device-conf", client_secret="topsecret")
    conf_device = start_device_authorization(metadata, conf_config; http=mock_conf_http)
    @test conf_device.user_code == "JKLM-NOPQ"
    @test startswith(conf_headers[], "Basic ")

    poll_conf_http = (
        post = (url; headers=nothing, body="", kwargs...) -> begin
            @test startswith(HTTP.header(headers, "Authorization"), "Basic ")
            token_doc = Dict("access_token" => "conf-token", "token_type" => "Bearer")
            return HTTP.Response(200, JSON.json(token_doc))
        end,
    )
    conf_device_doc = Dict(
        "device_code" => "conf-code",
        "user_code" => "JKLM-NOPQ",
        "verification_uri" => "https://verify.example",
        "expires_in" => 600,
        "interval" => 0,
    )
    conf_device_resp = DeviceAuthorizationResponse(JSON.parse(JSON.json(conf_device_doc)); issued_at=Dates.now(UTC))
    conf_token = poll_device_authorization_token(metadata, conf_config, conf_device_resp; http=poll_conf_http, sleep_function = _ -> nothing)
    @test conf_token.access_token == "conf-token"
end

function free_port()
    server = Sockets.listen(Sockets.InetAddr(Sockets.IPv4("127.0.0.1"), 0))
    sockname = Sockets.getsockname(server)
    port = sockname isa Tuple ? last(sockname) : sockname.port
    close(server)
    return port
end

function dispatch_loopback_callback(url::AbstractString; attempts::Integer=60, delay::Real=0.1)
    last_error = nothing
    for _ in 1:attempts
        try
            return HTTP.get(url; status_exception=false)
        catch err
            last_error = err
            sleep(delay)
        end
    end
    error("Failed to send loopback callback request after $(attempts) attempts: $(last_error)")
end

# The first real HTTP.get in a process must compile HTTP.jl's entire request
# pipeline. Under the flags julia-actions/julia-runtest uses (--check-bounds=yes,
# which invalidates precompiled native code) that takes ~16s, which is longer than
# the callback timeouts below allow - so the loopback tests timed out on CI while
# passing locally. Warm the client stack once, outside any timed section.
function warmup_http_client()
    port = free_port()
    router = HTTP.Router()
    HTTP.register!(router, "GET", "/warmup", _ -> HTTP.Response(200, "ok"))
    server = HTTP.serve!(router, DEFAULT_LOOPBACK_HOST, port)
    try
        HTTP.get("http://$(DEFAULT_LOOPBACK_HOST):$(port)/warmup"; status_exception=false, retry=false)
    catch err
        @warn "HTTP client warmup failed; loopback tests may be slow to start" err
    finally
        close(server)
    end
    return nothing
end

warmup_http_client()

@testset "Loopback callback addresses" begin
    issuer = "https://id.loopback.example"
    metadata = Dict(
        "issuer" => issuer,
        "authorization_endpoint" => "$(issuer)/authorize",
        "token_endpoint" => "$(issuer)/token",
        "code_challenge_methods_supported" => ["S256"],
    )
    mock_http = (get = (url; kwargs...) -> HTTP.Response(200, JSON.json(metadata)),)
    for (host, port, explicit_redirect) in (("127.0.0.1", 0, false), ("::1", 0, false), ("::1", free_port(), true))
        authority_host = host == "::1" ? "[::1]" : host
        configured_redirect = explicit_redirect ? "http://$(authority_host):$(port)/oauth/callback" : nothing
        config = PublicClientConfig(client_id="loopback-client", redirect_uri=configured_redirect)
        session = start_pkce_authorization_from_issuer(
            issuer, config;
            http=mock_http, open_browser=false, listener_host=host, listener_port=port,
        )
        try
            @test session.listener !== nothing
            session.listener === nothing && continue
            bound_port = HTTP.port(session.listener.server)
            expected = "http://$(authority_host):$(bound_port)/oauth/callback"
            @test bound_port > 0
            @test session.listener.port == bound_port
            @test OAuth.loopback_url(session.listener) == expected
            @test session.redirect_uri == expected
            @test session.client_config.redirect_uri == expected
            @test HTTP.URIs.queryparams(HTTP.URI(session.authorization_url))["redirect_uri"] == expected
            response = HTTP.get("$(expected)?code=local-code&state=$(session.state)"; retry=false)
            @test response.status == 200
            callback = wait_for_authorization_code(session; timeout=5)
            @test callback.code == "local-code"
        finally
            session.listener !== nothing && stop_loopback_listener(session.listener)
        end
    end
end

@testset "Loopback listener waits for the matching state" begin
    issuer = "https://id.loopback.example"
    metadata = Dict(
        "issuer" => issuer,
        "authorization_endpoint" => "$(issuer)/authorize",
        "token_endpoint" => "$(issuer)/token",
        "code_challenge_methods_supported" => ["S256"],
    )
    mock_http = (get = (url; kwargs...) -> HTTP.Response(200, JSON.json(metadata)),)
    config = PublicClientConfig(client_id="loopback-client")
    session = start_pkce_authorization_from_issuer(issuer, config;
        http=mock_http, open_browser=false, listener_port=0)
    url = OAuth.loopback_url(session.listener)
    callback(query) = HTTP.get("$(url)?$(query)"; retry=false, status_exception=false).status
    try
        # requests that do not carry this flow's state are refused without ending the flow
        @test callback("") == 400
        @test callback("code=forged&state=other") == 400
        # concurrent copies of the real redirect neither block nor replace the first
        gets = [Threads.@spawn(callback("code=real&state=$(session.state)")) for _ in 1:8]
        @test timedwait(() -> all(istaskdone, gets), 30) == :ok
        @test all(t -> istaskdone(t) && fetch(t) == 200, gets)
        result = wait_for_authorization_code(session; timeout=5)
        @test result.code == "real"
    finally
        stopper = @async stop_loopback_listener(session.listener)
        @test timedwait(() -> istaskdone(stopper), 30) == :ok
    end
end

@testset "Loopback listener flow" begin
    prm_doc = Dict("authorization_servers" => ["https://id.example.org"])
    oas_doc = Dict(
        "issuer" => "https://id.example.org",
        "authorization_endpoint" => "https://id.example.org/authorize",
        "token_endpoint" => "https://id.example.org/token",
        "code_challenge_methods_supported" => ["S256"],
    )
    token_doc = Dict("access_token" => "token123", "token_type" => "Bearer", "expires_in" => 60)
    responses = Dict(
        "https://prm.example/.well-known/oauth-protected-resource" => HTTP.Response(200, JSON.json(prm_doc)),
        "https://id.example.org/.well-known/oauth-authorization-server" => HTTP.Response(200, JSON.json(oas_doc)),
        "https://id.example.org/token" => HTTP.Response(200, JSON.json(token_doc)),
    )
    mock_http = (
        get = (url; kwargs...) -> begin
            response = get(responses, url, nothing)
            response === nothing && error("Unexpected GET for $url")
            return response
        end,
        post = (url; headers=nothing, body="", kwargs...) -> begin
            response = get(responses, url, nothing)
            response === nothing && error("Unexpected POST for $url")
            return response
        end,
    )
    port = free_port()
    config = PublicClientConfig(client_id="client", scopes=["openid"])
    session = start_pkce_authorization(
        "https://prm.example/.well-known/oauth-protected-resource",
        config;
        http=mock_http,
        open_browser=false,
        verbose=false,
        state="teststate",
        start_listener=true,
        listener_port=port,
    )
    @test session.listener !== nothing
    redirect_url = "http://$(DEFAULT_LOOPBACK_HOST):$(port)$(DEFAULT_LOOPBACK_PATH)"
    @test session.redirect_uri == redirect_url
    callback_task = @async dispatch_loopback_callback(
        "http://$(DEFAULT_LOOPBACK_HOST):$(port)$(DEFAULT_LOOPBACK_PATH)?code=abc123&state=$(session.state)";
        attempts=80,
        delay=0.1,
    )
    callback = wait_for_authorization_code(session; timeout=12)
    callback_response = fetch(callback_task)
    @test callback_response.status == 200
    @test callback.code == "abc123"
    @test callback.state == session.state
    token = exchange_code_for_token(session.authorization_server, session.client_config, callback.code, session.verifier; http=mock_http)
    @test token.access_token == "token123"
end

@testset "Complete PKCE authorization" begin
    prm_doc = Dict("authorization_servers" => ["https://id.example.io"])
    oas_doc = Dict(
        "issuer" => "https://id.example.io",
        "authorization_endpoint" => "https://id.example.io/authorize",
        "token_endpoint" => "https://id.example.io/token",
        "code_challenge_methods_supported" => ["S256"],
    )
    token_doc = Dict("access_token" => "tokenXYZ", "token_type" => "Bearer", "expires_in" => 90)
    responses = Dict(
        "https://prm.example/.well-known/oauth-protected-resource" => HTTP.Response(200, JSON.json(prm_doc)),
        "https://id.example.io/.well-known/oauth-authorization-server" => HTTP.Response(200, JSON.json(oas_doc)),
        "https://id.example.io/token" => HTTP.Response(200, JSON.json(token_doc)),
    )
    mock_http = (
        get = (url; kwargs...) -> begin
            response = get(responses, url, nothing)
            response === nothing && error("Unexpected GET for $url")
            return response
        end,
        post = (url; headers=nothing, body="", kwargs...) -> begin
            response = get(responses, url, nothing)
            response === nothing && error("Unexpected POST for $url")
            return response
        end,
    )
    port = free_port()
    config = PublicClientConfig(client_id="clientX", scopes=["openid"])
    state_value = "fixedstate"
    task = @async begin
        complete_pkce_authorization(
            "https://prm.example/.well-known/oauth-protected-resource",
            config;
            http=mock_http,
            state=state_value,
            open_browser=false,
            verbose=false,
            start_listener=true,
            listener_port=port,
            timeout=5,
        )
    end
    callback_response = dispatch_loopback_callback(
        "http://$(DEFAULT_LOOPBACK_HOST):$(port)$(DEFAULT_LOOPBACK_PATH)?code=xyz789&state=$(state_value)";
        attempts=80,
        delay=0.1,
    )
    @test callback_response.status == 200
    result = fetch(task)
    @test result.token.access_token == "tokenXYZ"
    @test result.callback.code == "xyz789"
    @test result.discovery.authorization_server.issuer == "https://id.example.io"
    @test result.session.discovery !== nothing

    port2 = free_port()
    state2 = "state2"
    task2 = @async begin
        complete_pkce_authorization_from_issuer(
            "https://id.example.io",
            config;
            http=mock_http,
            state=state2,
            open_browser=false,
            verbose=false,
            start_listener=true,
            listener_port=port2,
            timeout=5,
        )
    end
    callback_response2 = dispatch_loopback_callback(
        "http://$(DEFAULT_LOOPBACK_HOST):$(port2)$(DEFAULT_LOOPBACK_PATH)?code=uvw000&state=$(state2)";
        attempts=80,
        delay=0.1,
    )
    @test callback_response2.status == 200
    result2 = fetch(task2)
    @test result2.token.access_token == "tokenXYZ"
    @test result2.callback.code == "uvw000"
    @test result2.discovery.authorization_server.issuer == "https://id.example.io"
end

# A claims struct declared by the application: the store then persists
# AccessTokenRecord{AppClaims} and reads it back typed — no Dict{String,Any}
# in the persisted record, which is what a juliac --trim server needs.
Base.@kwdef struct AppClaims
    iss::Union{Nothing,String} = nothing
    sub::Union{Nothing,String} = nothing
    aud::Union{Nothing,String,Vector{String}} = nothing
    exp::Union{Nothing,Int64} = nothing
    iat::Union{Nothing,Int64} = nothing
    jti::Union{Nothing,String} = nothing
    client_id::Union{Nothing,String} = nothing
    scope::Union{Nothing,String} = nothing
    tenant::Union{Nothing,String} = nothing   # a custom claim the app declares
end

@testset "custom claims struct in the token store" begin
    rsa_pem = fixture_string("rsa_private.pem")
    issuer = JWTAccessTokenIssuer(
        issuer = "https://id.example.com",
        audience = ["https://api.example.com"],
        private_key = rsa_pem,
    )
    backend = AbstractStores.MemoryStore()
    stores = OAuth.AuthorizationServerStores(backend; claims = AppClaims)
    @test OAuth.claimstype(stores.access_tokens) === AppClaims
    issued = issue_access_token(
        issuer;
        subject = "user-9",
        client_id = "client-a",
        scope = ["read"],
        extra_claims = Dict{String,Any}("tenant" => "acme", "ignored_by_struct" => 1),
        store = stores.access_tokens,
    )
    header, payload, _, _ = OAuth.decode_compact_jwt(issued.token)
    @test header["typ"] == "JWT"
    @test header["alg"] == "RS256"
    @test !haskey(header, "kid")
    @test payload["sub"] == "user-9"
    @test payload["tenant"] == "acme"
    @test !haskey(payload, "ignored_by_struct")
    record = lookup_access_token(stores.access_tokens, issued.token)
    @test record isa AccessTokenRecord{AppClaims}
    @test record.claims.sub == "user-9"
    @test record.claims.tenant == "acme"
    @test record.claims.aud == ["https://api.example.com"] || record.claims.aud == "https://api.example.com"
    @test record.claims.exp isa Int64
    # introspection reads through the struct's fields
    handler = build_introspection_handler(stores.access_tokens; authenticator = AllowAllAuthenticator())
    resp = handler(HTTP.Request("POST", "/introspect", ["Content-Type" => "application/x-www-form-urlencoded"], "token=$(issued.token)"))
    doc = JSON.parse(String(resp.body))
    @test doc["active"] == true
    @test doc["iss"] == "https://id.example.com"
    @test doc["sub"] == "user-9"
    # A portable codec must decode the persisted record and nested claims at
    # their declared types rather than falling back to Dict{String,Any}.
    mktempdir() do directory
        json_store = FileStore{AccessTokenRecord{AppClaims}}(
            directory;
            codec = JSONCodec(),
        )
        store_access_token!(json_store, issued; now = issued.issued_at)
        json_record = lookup_access_token(json_store, issued.token)
        @test json_record isa AccessTokenRecord{AppClaims}
        @test json_record.claims isa AppClaims
        @test json_record.claims.tenant == "acme"
    end
    # the default path is unchanged: an untyped store keeps Dict{String,Any}
    default_store = InMemoryTokenStore()
    @test OAuth.claimstype(default_store) === Dict{String,Any}
    issued2 = issue_access_token(issuer; subject = "user-10", store = default_store)
    @test lookup_access_token(default_store, issued2.token).claims isa Dict{String,Any}

    @test_throws ArgumentError issue_access_token(
        issuer;
        subject = "user-11",
        confirmation_jkt = "thumbprint",
        store = stores.access_tokens,
    )
end

@testset "pre-built access-token signer" begin
    rsa_pem = fixture_string("rsa_private.pem")
    signer = OAuth.rsa_signer_from_bytes(rsa_pem)
    issuer = JWTAccessTokenIssuer(
        issuer = "https://id.example.com",
        audience = ["https://api.example.com"],
        signer = signer,
        alg = :RS256,
        kid = "prebuilt-rsa",
    )
    jwk = public_jwk(issuer)
    modulus, exponent = OAuth.rsa_public_components_from_private_bytes(rsa_pem)
    @test jwk["n"] == OAuth.base64urlencode(modulus)
    @test jwk["e"] == OAuth.base64urlencode(exponent)

    issued = issue_access_token(issuer; subject = "prebuilt-user")
    validator = TokenValidationConfig(
        issuer = "https://id.example.com",
        audience = ["https://api.example.com"],
        jwks = Dict("keys" => [jwk]),
    )
    @test validate_jwt_access_token(issued.token, validator).subject == "prebuilt-user"

    common = (; issuer="https://id.example.com", audience=["https://api.example.com"])
    @test_throws ArgumentError JWTAccessTokenIssuer(; common...)
    @test_throws ArgumentError JWTAccessTokenIssuer(; common..., private_key=rsa_pem, signer=signer)
    @test_throws ArgumentError JWTAccessTokenIssuer(; common..., signer=signer, alg=:ES256)
    ec_signer = OAuth.ecc_signer_from_bytes(fixture_string("ec_private.pem"), :P256)
    @test_throws ArgumentError JWTAccessTokenIssuer(; common..., signer=ec_signer, alg=:ES384)
end

@testset "Server helpers" begin
    prm_config = ProtectedResourceConfig(
        resource = "https://api.example.com",
        authorization_servers = ["https://id.example.com"],
        scopes_supported = ["openid", "profile"],
    )
    prm_router = HTTP.Router()
    prm_handler = register_protected_resource_metadata!(prm_router, prm_config)
    prm_response = prm_handler(HTTP.Request("GET", prm_config.path))
    prm_doc = JSON.parse(String(prm_response.body))
    @test prm_doc["authorization_servers"] == ["https://id.example.com"]

    as_config = AuthorizationServerConfig(
        issuer = "https://id.example.com",
        authorization_endpoint = "https://id.example.com/auth",
        token_endpoint = "https://id.example.com/token",
        jwks_uri = "https://id.example.com/jwks.json",
        grant_types_supported = ["authorization_code", "client_credentials"],
        scopes_supported = ["openid"],
        pushed_authorization_request_endpoint = "https://id.example.com/par",
        mtls_endpoint_aliases = Dict("token_endpoint" => "https://mtls.id.example.com/token"),
        authorization_response_iss_parameter_supported = true,
    )
    as_router = HTTP.Router()
    as_handler = register_authorization_server_metadata!(as_router, as_config)
    as_response = as_handler(HTTP.Request("GET", as_config.path))
    as_doc = JSON.parse(String(as_response.body))
    @test as_doc["issuer"] == "https://id.example.com"
    @test as_doc["pushed_authorization_request_endpoint"] == "https://id.example.com/par"
    @test as_doc["mtls_endpoint_aliases"]["token_endpoint"] == "https://mtls.id.example.com/token"
    @test as_doc["authorization_response_iss_parameter_supported"] == true
    @test as_doc["grant_types_supported"] == ["authorization_code", "client_credentials"]

    rsa_pem = fixture_string("rsa_private.pem")
    store = InMemoryTokenStore()
    issuer = JWTAccessTokenIssuer(
        issuer = "https://id.example.com",
        audience = ["https://api.example.com"],
        private_key = rsa_pem,
        kid = "kid-1",
    )
    issued = issue_access_token(
        issuer;
        subject = "user-123",
        client_id = "client-xyz",
        scope = ["read", "write"],
        store = store,
    )
    @test !isempty(issued.token)
    constrained = issue_access_token(
        issuer;
        subject = "user-123",
        scope = ["read"],
        confirmation_jkt = "thumbprint-demo",
    )
    @test haskey(constrained.claims, "cnf")
    @test constrained.claims["cnf"]["jkt"] == "thumbprint-demo"
    jwk = public_jwk(issuer)
    @test jwk["kid"] == "kid-1"
    jwks = Dict("keys" => [jwk])
    validator = TokenValidationConfig(
        issuer = "https://id.example.com",
        audience = ["https://api.example.com"],
        jwks = jwks,
    )
    claims = validate_jwt_access_token(issued.token, validator; required_scopes = ["read"])
    @test claims.subject == "user-123"
    @test "write" in claims.scope
    bad_use = deepcopy(jwk)
    bad_use["use"] = "enc"
    @test_throws ArgumentError TokenValidationConfig(issuer="https://id.example.com", audience=["https://api.example.com"], jwks=Dict("keys" => [bad_use]))
    bad_ops = deepcopy(jwk)
    bad_ops["key_ops"] = ["sign"]
    @test_throws ArgumentError TokenValidationConfig(issuer="https://id.example.com", audience=["https://api.example.com"], jwks=Dict("keys" => [bad_ops]))

    middleware = protected_resource_middleware(
        req -> begin
            req.context[:handled] = true
            HTTP.Response(200, "ok")
        end,
        validator;
        resource_metadata_url = "https://api.example.com/.well-known/oauth-protected-resource",
        required_scopes = ["read"],
    )
    req_missing = HTTP.Request("GET", "/resource")
    resp_missing = middleware(req_missing)
    @test resp_missing.status == 401
    header_missing = HTTP.header(resp_missing.headers, "WWW-Authenticate")
    @test occursin("resource_metadata", header_missing)
    @test occursin("error=\"invalid_token\"", header_missing)

    req_ok = HTTP.Request("GET", "/resource", ["Authorization" => "Bearer $(issued.token)"], "")
    resp_ok = middleware(req_ok)
    @test resp_ok.status == 200
    @test req_ok.context[:oauth_token].client_id == "client-xyz"
    @test req_ok.context[:oauth_token].confirmation_jkt === nothing

    jwks_router = HTTP.Router()
    jwks_handler = register_jwks_endpoint!(jwks_router, [jwk])
    jwks_response = jwks_handler(HTTP.Request("GET", DEFAULT_JWKS_PATH))
    jwks_doc = JSON.parse(String(jwks_response.body))
    @test length(jwks_doc["keys"]) == 1

    introspect = build_introspection_handler(store; authenticator = AllowAllAuthenticator())
    body = "token=$(issued.token)"
    req_introspect = HTTP.Request("POST", "/introspect", ["Content-Type" => "application/x-www-form-urlencoded"], body)
    resp_introspect = introspect(req_introspect)
    active_doc = JSON.parse(String(resp_introspect.body))
    @test active_doc["active"] == true
    @test active_doc["client_id"] == "client-xyz"
    @test HTTP.header(resp_introspect.headers, "Cache-Control") == "no-store"
    @test HTTP.header(resp_introspect.headers, "Pragma") == "no-cache"
    bad_hint_req = HTTP.Request("POST", "/introspect", ["Content-Type" => "application/x-www-form-urlencoded"], "token=$(issued.token)&token_type_hint=refresh_token")
    bad_hint_resp = introspect(bad_hint_req)
    @test bad_hint_resp.status == 400
    bad_hint_doc = JSON.parse(String(bad_hint_resp.body))
    @test bad_hint_doc["error"] == "unsupported_token_type"

    revoke = build_revocation_handler(store; authenticator = AllowAllAuthenticator())
    req_revoke = HTTP.Request("POST", "/revoke", ["Content-Type" => "application/x-www-form-urlencoded"], body)
    resp_revoke = revoke(req_revoke)
    @test resp_revoke.status == 200
    @test HTTP.header(resp_revoke.headers, "Cache-Control") == "no-store"
    @test HTTP.header(resp_revoke.headers, "Pragma") == "no-cache"
    bad_revoke = HTTP.Request("POST", "/revoke", ["Content-Type" => "application/x-www-form-urlencoded"], "token=$(issued.token)&token_type_hint=refresh_token")
    bad_revoke_resp = revoke(bad_revoke)
    @test bad_revoke_resp.status == 400
    @test JSON.parse(String(bad_revoke_resp.body))["error"] == "unsupported_token_type"

    resp_inactive = introspect(req_introspect)
    inactive_doc = JSON.parse(String(resp_inactive.body))
    @test inactive_doc["active"] == false
    @test HTTP.header(resp_inactive.headers, "Cache-Control") == "no-store"

    basic_auth = BasicCredentialsAuthenticator(credentials = Dict("client" => "secret"))
    introspect_auth = build_introspection_handler(store; authenticator = basic_auth)
    resp_unauth = introspect_auth(req_introspect)
    @test resp_unauth.status == 401
    basic_header = "Basic " * Base64.base64encode("client:secret")
    req_authd = HTTP.Request("POST", "/introspect", ["Authorization" => basic_header], body)
    resp_authd = introspect_auth(req_authd)
    @test resp_authd.status == 200

    dpop_client = DPoPAuth(
        private_key = fixture_string("ec_private.pem"),
        public_jwk = Dict(
            "kty" => "EC",
            "crv" => "P-256",
            "x" => "cp-fRlYuifWF9f3bsGBq3t5xueGOdsZ0vFSQRqrdJ2Y",
            "y" => "5iaMGjmGzt5OiwUyK6GaMcMIm-IUrO5YbB0MxouBbew",
        ),
    )
    dpop_token = issue_access_token(
        issuer;
        subject = "user-123",
        scope = ["read"],
        confirmation_jkt = OAuth.dpop_thumbprint(dpop_client),
    )
    dpop_claims = validate_jwt_access_token(dpop_token.token, validator)
    @test dpop_claims.confirmation_jkt == OAuth.dpop_thumbprint(dpop_client)
    resource_url = "https://api.example.com/.well-known/oauth-protected-resource"
    dpop_middleware = protected_resource_middleware(
        req -> begin
            req.context[:dpop] = true
            HTTP.Response(200, "ok")
        end,
        validator;
        resource_metadata_url = resource_url,
        required_scopes = ["read"],
    )
    missing_proof_req = HTTP.Request("GET", "/resource", ["Authorization" => "DPoP $(dpop_token.token)"], "")
    resp_missing = dpop_middleware(missing_proof_req)
    @test resp_missing.status == 401
    now_time = Dates.now(UTC)
    proof = OAuth.create_dpop_proof(dpop_client, "GET", "https://api.example.com/resource", now_time; access_token=dpop_token.token)
    req_dpop = HTTP.Request("GET", "/resource", ["Authorization" => "DPoP $(dpop_token.token)", "DPoP" => proof], "")
    resp_dpop = dpop_middleware(req_dpop)
    @test resp_dpop.status == 200
    @test req_dpop.context[:dpop]
    replay_resp = dpop_middleware(req_dpop)
    @test replay_resp.status == 401
    # RFC 9449: htu carries no query or fragment, and a request's query string is
    # ignored when the proof is checked. Scheme and host compare case-insensitively.
    dpop_payload(jwt) = JSON.parse(String(OAuth.base64urldecode(split(jwt, '.')[2])))
    query_proof = OAuth.create_dpop_proof(dpop_client, "GET", "https://API.example.com/resource?page=2&q=a%20b#top", Dates.now(UTC); access_token=dpop_token.token)
    @test dpop_payload(query_proof)["htu"] == "https://api.example.com/resource"
    query_req = HTTP.Request("GET", "/resource?page=2&q=a%20b", ["Authorization" => "DPoP $(dpop_token.token)", "DPoP" => query_proof], "")
    @test dpop_middleware(query_req).status == 200
    # a proof from a client that left the query in htu is still for this path
    signed_proof(htu) = begin
        proof_header = Dict{String,Any}("typ" => "dpop+jwt", "jwk" => dpop_client.public_jwk)
        proof_payload = Dict{String,Any}("htu" => htu, "htm" => "GET", "iat" => OAuth.datetime_to_unix(Dates.now(UTC)),
            "jti" => OAuth.random_state(), "ath" => OAuth.base64url(OAuth.SHA.sha256(codeunits(dpop_token.token))))
        OAuth.build_jws_compact(proof_header, proof_payload, dpop_client.signer, dpop_client.alg)
    end
    resource_request(target, proof) = HTTP.Request("GET", target, ["Authorization" => "DPoP $(dpop_token.token)", "DPoP" => proof], "")
    @test dpop_middleware(resource_request("/resource?page=2", signed_proof("https://api.example.com/resource?page=2"))).status == 200
    @test dpop_middleware(resource_request("/resource?page=2", signed_proof("HTTPS://API.EXAMPLE.COM/resource"))).status == 200
    # the path still has to match exactly
    @test dpop_middleware(resource_request("/resource?page=2", signed_proof("https://api.example.com/other"))).status == 401
    @test dpop_middleware(resource_request("/resource", signed_proof("https://api.example.com/Resource"))).status == 401
    @test dpop_middleware(resource_request("/resource", signed_proof("https://other.example.com/resource"))).status == 401
    # a proof naming an unknown alg is rejected without creating a Symbol
    interned(s) = ccall(:jl_symbol_lookup, Ptr{Cvoid}, (Cstring,), s) != C_NULL
    unknown_alg = "X" * uppercase(string(rand(UInt128); base=36))
    proof_parts = split(proof, '.')
    proof_header = JSON.parse(String(OAuth.base64urldecode(String(proof_parts[1]))))
    proof_header["alg"] = unknown_alg
    forged = join([OAuth.base64urlencode(JSON.json(proof_header)), proof_parts[2], proof_parts[3]], '.')
    forged_req = HTTP.Request("GET", "/resource", ["Authorization" => "DPoP $(dpop_token.token)", "DPoP" => forged], "")
    @test dpop_middleware(forged_req).status == 401
    @test !interned(unknown_alg)
    constrained_only = protected_resource_middleware(
        _ -> HTTP.Response(200, "ok"),
        validator;
        resource_metadata_url = resource_url,
        sender_constrained_only = true,
    )
    bearer_req = HTTP.Request("GET", "/resource", ["Authorization" => "Bearer $(issued.token)"], "")
    resp_constrained = constrained_only(bearer_req)
    @test resp_constrained.status == 401

    pss256_issuer = JWTAccessTokenIssuer(
        issuer = "https://id.example.com",
        audience = ["https://api.example.com"],
        private_key = rsa_pem,
        alg = :PS256,
        kid = "pss256",
    )
    pss256_token = issue_access_token(pss256_issuer; subject = "pss256")
    pss256_validator = TokenValidationConfig(
        issuer = "https://id.example.com",
        audience = ["https://api.example.com"],
        jwks = Dict("keys" => [public_jwk(pss256_issuer)]),
    )
    pss_claims = validate_jwt_access_token(pss256_token.token, pss256_validator)
    @test pss_claims.subject == "pss256"

    @test_throws ArgumentError JWTAccessTokenIssuer(
        issuer = "https://id.example.com",
        audience = ["https://api.example.com"],
        private_key = rsa_pem,
        alg = :PS384,
        kid = "pss384",
    )

    seed = Vector{UInt8}(1:32)
    secret, _pub = OAuth.ed25519_seed_keypair(seed)
    ed_issuer = JWTAccessTokenIssuer(
        issuer = "https://id.example.com",
        audience = ["https://api.example.com"],
        private_key = secret,
        alg = :EdDSA,
        kid = "ed-kid",
    )
    ed_token = issue_access_token(ed_issuer; subject = "ed-user")
    ed_header, _, _, _ = OAuth.decode_compact_jwt(ed_token.token)
    @test ed_header["alg"] == "EdDSA"
    ed_jwk = public_jwk(ed_issuer)
    @test ed_jwk["kty"] == "OKP"
    ed_validator = TokenValidationConfig(
        issuer = "https://id.example.com",
        audience = ["https://api.example.com"],
        jwks = Dict("keys" => [ed_jwk]),
    )
    ed_claims = validate_jwt_access_token(ed_token.token, ed_validator)
    @test ed_claims.subject == "ed-user"
end

@testset "Dynamic client registration" begin
    metadata_doc = Dict(
        "issuer" => "https://id.register",
        "registration_endpoint" => "https://id.register/register",
    )
    metadata = AuthorizationServerMetadata(JSON.parse(JSON.json(metadata_doc)))
    recorded_post = Ref{Any}(nothing)
    recorded_put = Ref{Any}(nothing)
    recorded_delete = Ref{Any}(nothing)
    mock_http = (
        post = (url; headers=nothing, body="", kwargs...) -> begin
            recorded_post[] = (url, headers, body)
            response = Dict(
                "client_id" => "generated",
                "registration_access_token" => "reg-token",
                "client_configuration_endpoint" => "https://id.register/register/generated",
            )
            return HTTP.Response(201, HTTP.Headers(), JSON.json(response))
        end,
        put = (url; headers=nothing, body="", kwargs...) -> begin
            recorded_put[] = (url, headers, body)
            response = Dict("client_id" => "generated", "client_name" => "Updated App")
            return HTTP.Response(200, HTTP.Headers(), JSON.json(response))
        end,
        delete = (url; headers=nothing, kwargs...) -> begin
            recorded_delete[] = (url, headers)
            return HTTP.Response(204, HTTP.Headers(), "")
        end,
    )
    client = register_dynamic_client(metadata, Dict("redirect_uris" => ["https://app.example/callback"]); http=mock_http, initial_access_token="seed-token")
    @test client["client_id"] == "generated"
    post_call = recorded_post[]
    @test post_call[1] == "https://id.register/register"
    @test HTTP.header(post_call[2], "Authorization") == "Bearer seed-token"
    @test occursin("redirect_uris", post_call[3])
    updated = update_dynamic_client("https://id.register/register/generated", Dict("client_name" => "Updated App"); http=mock_http, registration_access_token="reg-token")
    @test updated["client_name"] == "Updated App"
    put_call = recorded_put[]
    @test put_call[1] == "https://id.register/register/generated"
    @test HTTP.header(put_call[2], "Authorization") == "Bearer reg-token"
    delete_dynamic_client("https://id.register/register/generated"; http=mock_http, registration_access_token="reg-token")
    delete_call = recorded_delete[]
    @test delete_call[1] == "https://id.register/register/generated"
    @test HTTP.header(delete_call[2], "Authorization") == "Bearer reg-token"
    issuer_calls = Dict(
        "https://id.register/.well-known/oauth-authorization-server" => HTTP.Response(200, JSON.json(metadata_doc)),
        "https://id.register/.well-known/openid-configuration" => HTTP.Response(404, ""),
    )
    issuer_post = Ref{Any}(nothing)
    mock_http_issuer = (
        get = (url; kwargs...) -> begin
            response = get(issuer_calls, url, nothing)
            response === nothing && error("Unexpected GET for $url")
            return response
        end,
        post = (url; headers=nothing, body="", kwargs...) -> begin
            issuer_post[] = (url, headers, body)
            resp = Dict("client_id" => "issuer-client")
            return HTTP.Response(201, HTTP.Headers(), JSON.json(resp))
        end,
    )
    result = register_dynamic_client_from_issuer("https://id.register", Dict("client_name" => "Issuer App"); http=mock_http_issuer, initial_access_token="issuer-token")
    @test result.client["client_id"] == "issuer-client"
    issuer_call = issuer_post[]
    @test issuer_call[1] == "https://id.register/register"
    @test HTTP.header(issuer_call[2], "Authorization") == "Bearer issuer-token"
end

@testset "Constant-time secret comparison" begin
    @test OAuth.secure_compare("abc", "abc")
    @test !OAuth.secure_compare("abc", "abd")
    @test !OAuth.secure_compare("abc", "abcd")
    @test !OAuth.secure_compare("", "a")
    @test OAuth.secure_compare("", "")
    @test OAuth.secure_compare(UInt8[1, 2, 3], UInt8[1, 2, 3])
    @test !OAuth.secure_compare(UInt8[1, 2, 3], UInt8[1, 2, 4])
    @test !OAuth.secure_compare(nothing, "a")
    @test !OAuth.secure_compare("a", nothing)
    # non-ASCII must compare by bytes, not by character
    @test OAuth.secure_compare("café", "café")
    @test !OAuth.secure_compare("café", "cafe")
end

@testset "RFC 7638 JWK thumbprints" begin
    # RFC 7638 Section 3.1 worked example
    rfc_jwk = Dict{String,Any}(
        "kty" => "RSA",
        "n" => "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
        "e" => "AQAB",
    )
    @test OAuth.jwk_thumbprint(rfc_jwk) == "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"

    # optional members must not change the thumbprint (RFC 7638 Section 3.2)
    decorated = merge(rfc_jwk, Dict{String,Any}("alg" => "RS256", "kid" => "2011-04-29", "use" => "sig"))
    @test OAuth.jwk_thumbprint(decorated) == OAuth.jwk_thumbprint(rfc_jwk)
    # nor may private key material
    @test OAuth.jwk_thumbprint(merge(rfc_jwk, Dict{String,Any}("d" => "abc"))) == OAuth.jwk_thumbprint(rfc_jwk)

    ec_jwk = Dict{String,Any}("kty" => "EC", "crv" => "P-256", "x" => "abc", "y" => "def")
    @test OAuth.jwk_thumbprint(merge(ec_jwk, Dict{String,Any}("kid" => "k", "use" => "sig"))) == OAuth.jwk_thumbprint(ec_jwk)
    okp_jwk = Dict{String,Any}("kty" => "OKP", "crv" => "Ed25519", "x" => "abc")
    @test OAuth.jwk_thumbprint(merge(okp_jwk, Dict{String,Any}("alg" => "EdDSA"))) == OAuth.jwk_thumbprint(okp_jwk)

    @test_throws ArgumentError OAuth.jwk_thumbprint(Dict{String,Any}("n" => "a", "e" => "b"))
    @test_throws ArgumentError OAuth.jwk_thumbprint(Dict{String,Any}("kty" => "WAT", "x" => "a"))
    @test_throws ArgumentError OAuth.jwk_thumbprint(Dict{String,Any}("kty" => "RSA", "n" => "a"))

    @test OAuth.jwk_has_private_material(Dict("kty" => "EC", "d" => "x"))
    @test OAuth.jwk_has_private_material(Dict("kty" => "RSA", "q" => "x"))
    @test !OAuth.jwk_has_private_material(Dict("kty" => "EC", "x" => "a", "y" => "b"))
end

@testset "EC public JWK derivation" begin
    # regression: aws_ecc_key_pair_get_public_key returns void, so the old
    # `result == 0` check made every EC issuer without an explicit public_jwk fail
    ec_pem = fixture_string("ec_private.pem")
    signer = OAuth.ecc_signer_from_bytes(ec_pem, :P256)
    x, y = OAuth.ecc_public_coordinates(signer)
    @test length(x) == 32
    @test length(y) == 32

    issuer = JWTAccessTokenIssuer(
        issuer = "https://as.example",
        audience = ["https://api.example"],
        private_key = ec_pem,
        alg = :ES256,
        kid = "ec-key",
    )
    jwk = public_jwk(issuer)
    @test jwk["kty"] == "EC"
    @test jwk["crv"] == "P-256"
    @test jwk["kid"] == "ec-key"
    # and the derived JWK must actually verify tokens the issuer signs
    issued = issue_access_token(issuer; subject = "user-1", scope = ["read"])
    validator = TokenValidationConfig(
        issuer = "https://as.example",
        audience = ["https://api.example"],
        jwks = Dict("keys" => [jwk]),
    )
    claims = validate_jwt_access_token(issued.token, validator)
    @test claims.subject == "user-1"
end

@testset "Malformed tokens yield 401 not 500" begin
    rsa_pem = fixture_string("rsa_private.pem")
    issuer = JWTAccessTokenIssuer(
        issuer = "https://as.example",
        audience = ["https://api.example"],
        private_key = rsa_pem,
        alg = :RS256,
        kid = "k1",
    )
    validator = TokenValidationConfig(
        issuer = "https://as.example",
        audience = ["https://api.example"],
        jwks = Dict("keys" => [public_jwk(issuer)]),
    )

    seg(x) = OAuth.base64urlencode(x)
    bad_tokens = [
        "notajwt",
        "only.two",
        "!!!.@@@.###",
        "$(seg("notjson")).$(seg("notjson")).$(seg("sig"))",
        "$(seg("[1,2,3]")).$(seg("[1,2,3]")).$(seg("sig"))",
        "$(seg(JSON.json(Dict("typ" => "JWT")))).$(seg(JSON.json(Dict("iss" => "https://as.example")))).AAAA",
        "$(seg(JSON.json(Dict("alg" => 42)))).$(seg(JSON.json(Dict()))).AAAA",
    ]
    for token in bad_tokens
        @test_throws OAuthError validate_jwt_access_token(token, validator)
    end
    # an unknown alg is rejected without creating a Symbol (Symbols are never freed)
    interned(s) = ccall(:jl_symbol_lookup, Ptr{Cvoid}, (Cstring,), s) != C_NULL
    unknown_alg = "X" * uppercase(string(rand(UInt128); base=36))
    @test_throws OAuthError validate_jwt_access_token(
        "$(seg(JSON.json(Dict("alg" => unknown_alg)))).$(seg(JSON.json(Dict()))).AAAA", validator)
    @test !interned(unknown_alg)

    # the middleware must convert all of these into 401 responses
    middleware = OAuth.protected_resource_middleware(
        req -> HTTP.Response(200, "ok"),
        validator;
        resource_metadata_url = "https://api.example/.well-known/oauth-protected-resource",
    )
    for token in bad_tokens
        req = HTTP.Request("GET", "/data", ["Authorization" => "Bearer $token"])
        resp = middleware(req)
        @test resp.status == 401
    end

    # Valid signatures over malformed claim types are still untrusted input.
    now_seconds = Int(floor(Dates.datetime2unix(Dates.now(UTC))))
    base_claims = Dict{String,Any}(
        "iss" => "https://as.example",
        "aud" => "https://api.example",
        "iat" => now_seconds,
        "exp" => now_seconds + 300,
    )
    malformed_claims = [
        "aud" => Any[Dict("unexpected" => true)],
        "scope" => Any["read", 42],
        "sub" => Dict("unexpected" => true),
        "nbf" => "later",
        "cnf" => "not-an-object",
    ]
    for (name, value) in malformed_claims
        payload = merge(base_claims, Dict{String,Any}(name => value))
        token = OAuth.build_jws_compact(
            Dict{String,Any}("alg" => "RS256", "kid" => "k1"),
            payload,
            issuer.signer,
            :RS256,
        )
        @test_throws OAuthError validate_jwt_access_token(token, validator)
        req = HTTP.Request("GET", "/data", ["Authorization" => "Bearer $token"])
        @test middleware(req).status == 401
    end

    valid = issue_access_token(issuer; subject = "user-1")
    wrong_scheme = HTTP.Request("GET", "/data", ["Authorization" => "Basic $(valid.token)"])
    @test middleware(wrong_scheme).status == 401

    # a JWKS entry without kty is a configuration error, not a KeyError
    @test_throws ArgumentError TokenValidationConfig(
        issuer = "https://as.example", audience = ["x"], jwks = Dict("keys" => [Dict("kid" => "a")]))
    @test_throws ArgumentError TokenValidationConfig(
        issuer = "https://as.example", audience = ["x"], jwks = Dict("keys" => ["notanobject"]))
end

@testset "Authorization header parsing" begin
    creds(v) = OAuth.authorization_credentials(HTTP.Request("GET", "/", ["Authorization" => v]))
    @test creds("Bearer abc").token == "abc"
    @test creds("Bearer  abc").token == "abc"          # multiple spaces (RFC 9110)
    @test creds("Bearer abc ").token == "abc"          # trailing whitespace
    @test creds("  Bearer abc").token == "abc"
    @test creds("Bearer abc").scheme == "Bearer"
    @test creds("") === nothing
    @test creds("Bearer") === nothing
    @test creds("Bearer ") === nothing

    # Authentication schemes are case-insensitive. OAuth client credentials
    # additionally use application/x-www-form-urlencoded encoding before Base64.
    endpoint_auth = client_credentials_authenticator(Dict("client name" => "s:cret"))
    encoded = Base64.base64encode("client+name:s%3Acret")
    client = endpoint_auth(
        HTTP.Request("POST", "/token", ["Authorization" => "basic $encoded"]),
        Dict{String,String}(),
    )
    @test client.client_id == "client name"
    management_auth = BasicCredentialsAuthenticator(credentials = Dict("client" => "secret"))
    management_req = HTTP.Request(
        "POST",
        "/introspect",
        ["Authorization" => "bAsIc $(Base64.base64encode("client:secret"))"],
    )
    @test OAuth.authenticate_request(management_auth, management_req)
end

@testset "Malformed requests get 4xx responses" begin
    issuer = JWTAccessTokenIssuer(issuer = "https://as.example", audience = ["https://api.example"],
        private_key = generate_ec_private_key(), alg = :ES256, kid = "k1")
    form_headers = ["Content-Type" => "application/x-www-form-urlencoded"]
    basic(raw) = "Basic " * Base64.base64encode(raw)
    error_code(resp) = JSON.parse(String(resp.body))["error"]

    token_endpoint = build_token_endpoint(TokenEndpointConfig(
        code_store = InMemoryAuthorizationCodeStore(), token_issuer = issuer,
        client_authenticator = client_credentials_authenticator(Dict("c1" => "secret"))))
    for body in ("grant_type=%zz", "é=1&grant_type=authorization_code", "grant_type=authorization_code&é")
        resp = token_endpoint(HTTP.Request("POST", "/token", form_headers, body))
        @test resp.status == 400
        @test error_code(resp) in ("invalid_request", "invalid_client")
    end
    code_request = "grant_type=authorization_code&code=x&redirect_uri=y"
    for credentials in ("é:x", "c1:é", "é", "c%zz:secret")
        resp = token_endpoint(HTTP.Request("POST", "/token",
            vcat(form_headers, ["Authorization" => basic(credentials)]), code_request))
        @test resp.status == 401
        @test error_code(resp) == "invalid_client"
    end

    authorize = build_authorization_endpoint(AuthorizationEndpointConfig(
        code_store = InMemoryAuthorizationCodeStore(),
        redirect_uri_resolver = (req, client_id, requested) -> "https://app.example/cb",
        consent_handler = (req, ctx) -> grant_authorization("user")))
    resp = authorize(HTTP.Request("GET", "/authorize?client_id=c1&state=%zz"))
    @test resp.status == 400
    @test HTTP.header(resp.headers, "Location", "") == ""

    store = InMemoryTokenStore()
    authenticator = BasicCredentialsAuthenticator(credentials = Dict("rs" => "pw"))
    for build in (build_introspection_handler, build_revocation_handler)
        handler = build(store; authenticator)
        @test handler(HTTP.Request("POST", "/x", ["Authorization" => basic("é:x")], "token=x")).status == 401
        for body in ("token=%zz", "token=a b\t#?", "é=1")
            resp = handler(HTTP.Request("POST", "/x", ["Authorization" => basic("rs:pw")], body))
            @test resp.status in (200, 400)
        end
        @test error_code(handler(HTTP.Request("POST", "/x", ["Authorization" => basic("rs:pw")], "token=%zz"))) == "invalid_request"
    end
    introspect = build_introspection_handler(store; authenticator)
    issued = issue_access_token(issuer; subject = "user", store)
    resp = introspect(HTTP.Request("POST", "/x", ["Authorization" => basic("rs:pw")], "token=$(issued.token)"))
    @test JSON.parse(String(resp.body))["active"]

    # A signature of the wrong length is an invalid token, not an internal error.
    validator = TokenValidationConfig(issuer = "https://as.example", audience = ["https://api.example"],
        jwks = Dict("keys" => [public_jwk(issuer)]))
    middleware = protected_resource_middleware(req -> HTTP.Response(200, "ok"), validator;
        resource_metadata_url = "https://api.example/.well-known/oauth-protected-resource")
    header_segment, payload_segment, _ = split(issued.token, '.')
    for signature in ("", "AAAA", OAuth.base64url(zeros(UInt8, 63)), OAuth.base64url(zeros(UInt8, 96)))
        forged = string(header_segment, '.', payload_segment, '.', signature)
        @test middleware(HTTP.Request("GET", "/r", ["Authorization" => "Bearer $(forged)"])).status == 401
    end
    @test middleware(HTTP.Request("GET", "/r", ["Authorization" => "Bearer $(issued.token)"])).status == 200

    # NumericDate claims outside the representable range are not times.
    @test OAuth.parse_numeric_claim(1.0e300) === nothing
    @test OAuth.parse_numeric_claim(big(10)^30) === nothing
    @test OAuth.parse_numeric_claim(typemax(Int)) === nothing
    @test OAuth.parse_numeric_claim(-1) === nothing
    @test OAuth.parse_numeric_claim("not a number") === nothing
    @test OAuth.parse_numeric_claim(true) === nothing
    @test OAuth.parse_numeric_claim(1700000000) == Dates.unix2datetime(1700000000)
    @test OAuth.parse_numeric_claim(1700000000.9) == Dates.unix2datetime(1700000000)
    @test OAuth.parse_numeric_claim("1700000000") == Dates.unix2datetime(1700000000)
    signed(payload) = OAuth.build_jws_compact(OAuth.JOSEHeader(; alg = "ES256", kid = "k1"), payload, issuer.signer, :ES256)
    far_future = signed(Dict{String,Any}("iss" => "https://as.example", "aud" => "https://api.example", "exp" => 1.0e300))
    @test middleware(HTTP.Request("GET", "/r", ["Authorization" => "Bearer $(far_future)"])).status == 401
end

@testset "Authorization endpoint PKCE enforcement" begin
    resolver = (req, client_id, requested) -> "https://app.example/cb"
    consent = (req, ctx) -> grant_authorization("user-1")
    location_of(resp) = OAuth.header_value(resp.headers, "Location", "")

    # default: PKCE required, S256 only
    store = InMemoryAuthorizationCodeStore()
    handler = build_authorization_endpoint(AuthorizationEndpointConfig(
        code_store = store, redirect_uri_resolver = resolver, consent_handler = consent))

    resp = handler(HTTP.Request("GET", "/authorize?client_id=c1&response_type=code&state=s1"))
    @test resp.status == 302
    @test occursin("error=invalid_request", location_of(resp))
    @test !occursin("code=", location_of(resp))
    @test occursin("state=s1", location_of(resp))

    # plain is rejected by default, both explicitly and via the RFC 7636 default
    resp = handler(HTTP.Request("GET", "/authorize?client_id=c1&response_type=code&code_challenge=abc"))
    @test occursin("error=invalid_request", location_of(resp))
    resp = handler(HTTP.Request("GET", "/authorize?client_id=c1&response_type=code&code_challenge=abc&code_challenge_method=plain"))
    @test occursin("error=invalid_request", location_of(resp))

    # S256 is accepted
    verifier = generate_pkce_verifier()
    challenge = pkce_challenge(verifier)
    resp = handler(HTTP.Request("GET", "/authorize?client_id=c1&response_type=code&code_challenge=$(challenge)&code_challenge_method=S256"))
    @test occursin("code=", location_of(resp))

    # opt out for legacy clients
    lax_store = InMemoryAuthorizationCodeStore()
    lax = build_authorization_endpoint(AuthorizationEndpointConfig(
        code_store = lax_store, redirect_uri_resolver = resolver, consent_handler = consent,
        require_pkce = false, allowed_code_challenge_methods = ["S256", "plain"]))
    resp = lax(HTTP.Request("GET", "/authorize?client_id=c1&response_type=code"))
    @test occursin("code=", location_of(resp))
    resp = lax(HTTP.Request("GET", "/authorize?client_id=c1&response_type=code&code_challenge=$(verifier.verifier)"))
    @test occursin("code=", location_of(resp))
    resp = lax(HTTP.Request("GET", "/authorize?client_id=c1&response_type=code&code_challenge=$(repeat("a", 42))"))
    @test occursin("error=invalid_request", location_of(resp))
    resp = lax(HTTP.Request("GET", "/authorize?client_id=c1&response_type=code&code_challenge=$(repeat("a", 42))%21"))
    @test occursin("error=invalid_request", location_of(resp))

    @test_throws ArgumentError AuthorizationEndpointConfig(
        code_store = store, redirect_uri_resolver = resolver, consent_handler = consent,
        allowed_code_challenge_methods = String[])
    @test_throws ArgumentError AuthorizationEndpointConfig(
        code_store = store, redirect_uri_resolver = resolver, consent_handler = consent,
        allowed_code_challenge_methods = ["S512"])
end

@testset "Stores do not retain expired entries" begin
    now_time = Dates.now(UTC)
    past = now_time - Dates.Hour(24)

    code_store = InMemoryAuthorizationCodeStore()
    for i in 1:50
        store_authorization_code!(code_store, OAuth.AuthorizationCodeRecord(
            "expired-$i", "c1", "https://app/cb", String[], "u", nothing, nothing,
            past, past + Dates.Second(60), nothing, String[], Dict{String,Any}()))
    end
    @test isempty(code_store)
    live = OAuth.AuthorizationCodeRecord(
        "live", "c1", "https://app/cb", String[], "u", nothing, nothing,
        now_time, now_time + Dates.Hour(1), nothing, String[], Dict{String,Any}())
    store_authorization_code!(code_store, live)
    @test consume_authorization_code!(code_store, "live") !== nothing

    token_store = InMemoryTokenStore()
    for i in 1:50
        store_access_token!(token_store, OAuth.IssuedAccessToken(
            "expired-$i", Dict{String,Any}(), String[], past, past + Dates.Second(60), "c1", "u", nothing))
    end
    @test isempty(token_store)
    store_access_token!(token_store, OAuth.IssuedAccessToken(
        "live", Dict{String,Any}(), String[], now_time, now_time + Dates.Hour(1), "c1", "u", nothing))
    @test lookup_access_token(token_store, "live") !== nothing
end

@testset "AbstractStores authorization-server state" begin
    backend = MemoryStore()
    stores = OAuth.authorization_server_stores(backend)
    @test stores isa NamedTuple
    @test stores.access_tokens isa OAuth.AccessTokenStore
    @test stores.authorization_codes isa OAuth.AuthorizationCodeStore
    @test stores.refresh_grants isa OAuth.RefreshTokenGrantStore

    typed_stores = AuthorizationServerStores(backend)
    @test typed_stores.access_tokens isa OAuth.AccessTokenStore
    @test typed_stores.authorization_codes isa OAuth.AuthorizationCodeStore
    @test typed_stores.refresh_grants isa OAuth.RefreshTokenGrantStore
    independent_stores = AuthorizationServerStores(;
        access_tokens=InMemoryTokenStore(),
        authorization_codes=InMemoryAuthorizationCodeStore(),
        refresh_grants=InMemoryRefreshTokenGrantStore(),
    )
    @test independent_stores isa AuthorizationServerStores

    now_time = Dates.now(UTC)
    long_token = repeat("jwt-segment.", 80)
    issued = OAuth.IssuedAccessToken(
        long_token,
        Dict{String,Any}("sub" => "user-1"),
        ["read"],
        now_time,
        now_time + Dates.Hour(1),
        "client-1",
        "user-1",
        nothing,
    )
    store_access_token!(stores.access_tokens, issued; now=now_time)
    @test lookup_access_token(stores.access_tokens, long_token).subject == "user-1"
    access_keys = collect(keys(backend; prefix="oauth/access/"))
    @test length(access_keys) == 1
    @test !occursin(long_token, only(access_keys))
    @test revoke_access_token!(stores.access_tokens, long_token)
    @test lookup_access_token(stores.access_tokens, long_token) === nothing

    code = OAuth.AuthorizationCodeRecord(
        "code-1",
        "client-1",
        "https://app.example/callback",
        ["read"],
        "user-1",
        nothing,
        nothing,
        now_time,
        now_time + Dates.Minute(1),
        nothing,
        String[],
        Dict{String,Any}(),
    )
    store_authorization_code!(stores.authorization_codes, code; now=now_time)
    @test consume_authorization_code!(
        stores.authorization_codes,
        code.code,
    ) == code
    @test consume_authorization_code!(
        stores.authorization_codes,
        code.code,
    ) === nothing

    mktempdir() do directory
        file_backend = FileStore(directory)
        file_stores = OAuth.authorization_server_stores(file_backend)
        store_access_token!(file_stores.access_tokens, issued; now=now_time)

        reopened = OAuth.authorization_server_stores(FileStore(directory))
        @test lookup_access_token(reopened.access_tokens, long_token).token ==
            long_token
        @test all(sizeof(filename) <= 255 for filename in readdir(directory))

        resolver = (_request, _client, redirect) -> redirect
        consent = (_request, _context) -> grant_authorization("user-1")
        @test_throws ArgumentError AuthorizationEndpointConfig(
            code_store=file_stores.authorization_codes,
            redirect_uri_resolver=resolver,
            consent_handler=consent,
        )
    end

    # a backend that cannot hold every record type is rejected up front rather
    # than failing on the first `put!` with a `convert` error
    @test_throws ArgumentError OAuth.authorization_server_stores(MemoryStore{String}())
    @test_throws ArgumentError AuthorizationServerStores(MemoryStore{String}())
end

@testset "TokenService issuance and refresh families" begin
    stores = AuthorizationServerStores(MemoryStore())
    issuer = JWTAccessTokenIssuer(
        issuer="https://as.example",
        audience=["https://api.example"],
        private_key=fixture_string("rsa_private.pem"),
        alg=:RS256,
        kid="service-key",
    )
    service = TokenService(
        stores;
        issuer,
        refresh_token_ttl_seconds=3600,
    )
    resolver = (_request, _client, redirect) -> redirect
    consent = (_request, _context) -> grant_authorization("user-1")
    @test AuthorizationEndpointConfig(
        stores;
        redirect_uri_resolver=resolver,
        consent_handler=consent,
    ) isa AuthorizationEndpointConfig
    @test TokenEndpointConfig(
        stores;
        token_issuer=issuer,
        client_authenticator=(_request, _params) ->
            TokenEndpointClient("client-1"; public=true),
    ) isa TokenEndpointConfig
    @test_throws ArgumentError TokenEndpointConfig(
        stores,
        service;
        client_authenticator=(_request, _params) ->
            TokenEndpointClient("client-1"; public=true),
        allowed_grant_types=["authorization_code", "refresh_token"],
        refresh_token_generator=(_record, _client) -> "custom",
    )
    @test_throws ArgumentError TokenEndpointConfig(
        stores,
        service;
        client_authenticator=(_request, _params) ->
            TokenEndpointClient("client-1"; public=true),
        allowed_grant_types=["authorization_code", "refresh_token"],
        refresh_token_ttl_seconds=60,
    )
    other_stores = AuthorizationServerStores(MemoryStore())
    @test_throws ArgumentError TokenEndpointConfig(;
        code_store=stores.authorization_codes,
        token_issuer=issuer,
        client_authenticator=(_request, _params) ->
            TokenEndpointClient("client-1"; public=true),
        token_store=other_stores.access_tokens,
        allowed_grant_types=["authorization_code", "refresh_token"],
        refresh_grant_store=stores.refresh_grants,
        token_service=service,
    )
    @test_throws ArgumentError TokenEndpointConfig(;
        code_store=stores.authorization_codes,
        token_issuer=issuer,
        client_authenticator=(_request, _params) ->
            TokenEndpointClient("client-1"; public=true),
        allowed_grant_types=["authorization_code", "refresh_token"],
        refresh_grant_store=other_stores.refresh_grants,
        token_service=service,
    )
    now_time = Dates.now(UTC)
    issued = issue_token_pair!(
        service;
        client_id="client-1",
        subject="user-1",
        scope=["read", "write"],
        resource=["https://api.example"],
        extra_claims=Dict{String,Any}("email" => "user@example.com"),
        now=now_time,
    )
    @test startswith(issued.refresh_token, "oauth-rt1.")
    @test lookup_access_token(service, issued.access_token.token).subject == "user-1"
    @test lookup_refresh_token_grant(service, issued.refresh_token).subject == "user-1"
    original_expiry = issued.refresh_grant.expires_at
    @test original_expiry == now_time + Dates.Hour(1)

    rotated = refresh_token_pair!(
        service,
        issued.refresh_token;
        client_id="client-1",
        scope=["read"],
        extra_claims=Dict{String,Any}("refreshed" => true),
        now=now_time + Dates.Minute(10),
    )
    @test rotated.refresh_token != issued.refresh_token
    @test rotated.access_token.scope == ["read"]
    @test rotated.access_token.claims["email"] == "user@example.com"
    @test rotated.access_token.claims["refreshed"] == true
    @test rotated.refresh_grant.scope == ["read", "write"]
    @test rotated.refresh_grant.expires_at == original_expiry
    @test lookup_refresh_token_grant(service, issued.refresh_token) === nothing
    @test lookup_refresh_token_grant(service, rotated.refresh_token) !== nothing

    wrong_client = try
        refresh_token_pair!(
            service,
            rotated.refresh_token;
            client_id="client-2",
            now=now_time + Dates.Minute(11),
        )
        nothing
    catch error
        error
    end
    @test wrong_client isa OAuthError
    @test wrong_client.code == :invalid_grant
    @test lookup_refresh_token_grant(service, rotated.refresh_token) !== nothing

    widened = try
        refresh_token_pair!(
            service,
            rotated.refresh_token;
            client_id="client-1",
            scope=["read", "admin"],
            now=now_time + Dates.Minute(11),
        )
        nothing
    catch error
        error
    end
    @test widened isa OAuthError
    @test widened.code == :invalid_scope
    @test lookup_refresh_token_grant(service, rotated.refresh_token) !== nothing

    replay = try
        refresh_token_pair!(
            service,
            issued.refresh_token;
            client_id="client-1",
            now=now_time + Dates.Minute(12),
        )
        nothing
    catch error
        error
    end
    @test replay isa OAuthError
    @test replay.code == :invalid_grant
    @test lookup_refresh_token_grant(service, rotated.refresh_token) === nothing

    concurrent = issue_token_pair!(
        service;
        client_id="client-1",
        subject="user-1",
        scope=["read"],
        now=now_time + Dates.Minute(12),
    )
    gate = Base.Event()
    tasks = [Threads.@spawn begin
        wait(gate)
        try
            refresh_token_pair!(
                service,
                concurrent.refresh_token;
                client_id="client-1",
                now=now_time + Dates.Minute(13),
            )
        catch error
            error isa OAuthError || rethrow()
            error
        end
    end for _ in 1:16]
    notify(gate)
    outcomes = fetch.(tasks)
    winners = filter(outcome -> outcome isa IssuedTokenPair, outcomes)
    @test length(winners) == 1
    @test count(outcome -> outcome isa OAuthError, outcomes) == 15
    @test lookup_refresh_token_grant(
        service,
        only(winners).refresh_token,
    ) === nothing

    replacement = issue_token_pair!(
        service;
        client_id="client-1",
        subject="user-1",
        scope=["read"],
        now=now_time + Dates.Minute(13),
    )
    @test revoke_access_token!(service, replacement.access_token.token)
    @test lookup_access_token(service, replacement.access_token.token) === nothing
    @test revoke_refresh_token_grant!(service, replacement.refresh_token)
    @test lookup_refresh_token_grant(service, replacement.refresh_token) === nothing
end

@testset "Introspection and revocation accept any AccessTokenStore" begin
    rsa_pem = fixture_string("rsa_private.pem")
    issuer = JWTAccessTokenIssuer(
        issuer = "https://as.example", audience = ["https://api.example"],
        private_key = rsa_pem, alg = :RS256, kid = "k1")
    # not an InMemoryTokenStore: a prefixed view over a shared backend
    store = OAuth.authorization_server_stores(MemoryStore()).access_tokens
    issued = issue_access_token(issuer; subject = "user-1", client_id = "c1",
        scope = ["read"], store = store)

    form(body) = HTTP.Request("POST", "/x",
        ["Content-Type" => "application/x-www-form-urlencoded"], body)
    introspect = build_introspection_handler(store; authenticator = AllowAllAuthenticator())
    revoke = build_revocation_handler(store; authenticator = AllowAllAuthenticator())

    doc = JSON.parse(String(introspect(form("token=$(issued.token)")).body))
    @test doc["active"] == true
    @test doc["client_id"] == "c1"
    @test revoke(form("token=$(issued.token)")).status == 200
    @test JSON.parse(String(introspect(form("token=$(issued.token)")).body))["active"] == false
    # revoking an unknown token is a no-op that reports it found nothing
    @test revoke_access_token!(store, "never-issued") == false
end

@testset "Server state expires through the store TTL" begin
    now_time = Dates.now(UTC)

    code_store = InMemoryAuthorizationCodeStore()
    store_authorization_code!(code_store, OAuth.AuthorizationCodeRecord(
        "soon", "c1", "https://app/cb", String[], "u", nothing, nothing,
        now_time, now_time + Dates.Millisecond(250), nothing, String[],
        Dict{String,Any}()); now = now_time)
    @test !isempty(code_store)

    token_store = InMemoryTokenStore()
    store_access_token!(token_store, OAuth.IssuedAccessToken(
        "soon-token", Dict{String,Any}(), String[], now_time,
        now_time + Dates.Millisecond(250), "c1", "u", nothing); now = now_time)
    @test lookup_access_token(token_store, "soon-token") !== nothing

    grant_store = InMemoryRefreshTokenGrantStore()
    store_refresh_token_grant!(grant_store, OAuth.RefreshTokenGrantRecord(
        "soon-grant", "c1", "u", String[], String[], nothing, Dict{String,Any}(),
        now_time, now_time + Dates.Millisecond(250)); now = now_time)
    # a grant with no expiry must not get one
    store_refresh_token_grant!(grant_store, OAuth.RefreshTokenGrantRecord(
        "forever", "c1", "u", String[], String[], nothing, Dict{String,Any}(),
        now_time, nothing); now = now_time)
    @test lookup_refresh_token_grant(grant_store, "soon-grant") !== nothing

    sleep(0.4)

    @test consume_authorization_code!(code_store, "soon") === nothing
    @test isempty(code_store)
    @test lookup_access_token(token_store, "soon-token") === nothing
    @test lookup_refresh_token_grant(grant_store, "soon-grant") === nothing
    @test lookup_refresh_token_grant(grant_store, "forever") !== nothing
end

@testset "Single-use consume has exactly one winner under concurrency" begin
    now_time = Dates.now(UTC)
    code_store = InMemoryAuthorizationCodeStore()
    grant_store = InMemoryRefreshTokenGrantStore()
    for trial in 1:25
        code = "race-code-$trial"
        token = "race-token-$trial"
        store_authorization_code!(code_store, OAuth.AuthorizationCodeRecord(
            code, "c1", "https://app/cb", String[], "u", nothing, nothing,
            now_time, now_time + Dates.Minute(5), nothing, String[],
            Dict{String,Any}()); now = now_time)
        store_refresh_token_grant!(grant_store, OAuth.RefreshTokenGrantRecord(
            token, "c1", "u", String[], String[], nothing, Dict{String,Any}(),
            now_time, now_time + Dates.Minute(5)); now = now_time)

        codes = Vector{Any}(undef, 8)
        grants = Vector{Any}(undef, 8)
        @sync for i in 1:8
            Threads.@spawn codes[i] = consume_authorization_code!(code_store, code)
            Threads.@spawn grants[i] = consume_refresh_token_grant!(grant_store, token)
        end
        @test count(!isnothing, codes) == 1
        @test count(!isnothing, grants) == 1
    end
    @test isempty(code_store)
    @test isempty(grant_store)
end

@testset "Server stores are checked for the traits OAuth relies on" begin
    rsa_pem = fixture_string("rsa_private.pem")
    issuer = JWTAccessTokenIssuer(
        issuer = "https://as.example", audience = ["https://api.example"],
        private_key = rsa_pem, alg = :RS256)
    authenticator = (req, params) -> TokenEndpointClient("c1"; public = true)

    mktempdir() do directory
        # FileStore has TTL but no cross-process compare-and-swap
        nonatomic_codes = FileStore{OAuth.AuthorizationCodeRecord}(joinpath(directory, "codes"))
        @test AbstractStores.supportsttl(nonatomic_codes)
        @test !AbstractStores.isatomic(nonatomic_codes)
        @test_throws ArgumentError TokenEndpointConfig(
            code_store = nonatomic_codes, token_issuer = issuer,
            client_authenticator = authenticator)

        nonatomic_grants = FileStore{OAuth.RefreshTokenGrantRecord}(joinpath(directory, "grants"))
        @test_throws ArgumentError TokenEndpointConfig(
            code_store = InMemoryAuthorizationCodeStore(), token_issuer = issuer,
            client_authenticator = authenticator,
            allowed_grant_types = ["authorization_code", "refresh_token"],
            refresh_grant_store = nonatomic_grants)

        # RawCodec has nowhere to put an expiry, so the store reports no TTL
        nottl_tokens = FileStore{OAuth.AccessTokenRecord}(joinpath(directory, "tokens"); codec = RawCodec())
        @test !AbstractStores.supportsttl(nottl_tokens)
        @test_throws ArgumentError TokenEndpointConfig(
            code_store = InMemoryAuthorizationCodeStore(), token_issuer = issuer,
            client_authenticator = authenticator, token_store = nottl_tokens)
    end
end

@testset "Token endpoint grant type validation" begin
    rsa_pem = fixture_string("rsa_private.pem")
    issuer = JWTAccessTokenIssuer(
        issuer = "https://as.example", audience = ["https://api.example"],
        private_key = rsa_pem, alg = :RS256)
    store = InMemoryAuthorizationCodeStore()
    authenticator = (req, params) -> TokenEndpointClient("c1"; public = true)
    # grant types the built-in handler cannot serve must be rejected up front
    @test_throws ArgumentError TokenEndpointConfig(
        code_store = store, token_issuer = issuer, client_authenticator = authenticator,
        allowed_grant_types = ["authorization_code", "refresh_token"])
    @test_throws ArgumentError TokenEndpointConfig(
        code_store = store, token_issuer = issuer, client_authenticator = authenticator,
        allowed_grant_types = ["client_credentials"])
    cfg = TokenEndpointConfig(
        code_store = store, token_issuer = issuer, client_authenticator = authenticator)
    @test "authorization_code" in cfg.allowed_grant_types
end

@testset "select_authorization_server exact issuer matching" begin
    metadata = ProtectedResourceMetadata(JSON.parse("""{"authorization_servers":["https://idp.example"]}"""))
    @test select_authorization_server(metadata) == "https://idp.example"
    @test select_authorization_server(metadata; issuer = "https://idp.example") == "https://idp.example"
    @test_throws OAuthError select_authorization_server(metadata; issuer = "https://idp.example/")
    @test_throws OAuthError select_authorization_server(metadata; issuer = "https://other.example")

    trailing = ProtectedResourceMetadata(JSON.parse("""{"authorization_servers":["https://idp.example/"]}"""))
    @test select_authorization_server(trailing; issuer = "https://idp.example/") == "https://idp.example/"
    @test_throws OAuthError select_authorization_server(trailing; issuer = "https://idp.example")
end

@testset "DPoP end-to-end with decorated JWK" begin
    # Real-world clients (and OAuth.jl's own `public_jwk`) publish JWKs carrying
    # kid/alg/use. Before the RFC 7638 fix those extra members changed the computed
    # thumbprint, so the jkt never matched a compliant server's and DPoP broke.
    rsa_pem = fixture_string("rsa_private.pem")
    issuer = JWTAccessTokenIssuer(
        issuer = "https://as.example",
        audience = ["https://api.example.com"],
        private_key = rsa_pem,
        alg = :RS256,
        kid = "k1",
    )
    validator = TokenValidationConfig(
        issuer = "https://as.example",
        audience = ["https://api.example.com"],
        jwks = Dict("keys" => [public_jwk(issuer)]),
    )
    bare_jwk = Dict{String,Any}(
        "kty" => "EC",
        "crv" => "P-256",
        "x" => "cp-fRlYuifWF9f3bsGBq3t5xueGOdsZ0vFSQRqrdJ2Y",
        "y" => "5iaMGjmGzt5OiwUyK6GaMcMIm-IUrO5YbB0MxouBbew",
    )
    decorated_jwk = merge(bare_jwk, Dict{String,Any}("kid" => "dpop-1", "alg" => "ES256", "use" => "sig"))
    client = DPoPAuth(private_key = fixture_string("ec_private.pem"), public_jwk = decorated_jwk)

    # the thumbprint must match what a spec-compliant peer computes from the bare key
    @test OAuth.dpop_thumbprint(client) == OAuth.jwk_thumbprint(bare_jwk)

    token = issue_access_token(issuer; subject = "user-9", scope = ["read"],
        confirmation_jkt = OAuth.jwk_thumbprint(bare_jwk))
    resource_url = "https://api.example.com/.well-known/oauth-protected-resource"
    middleware = protected_resource_middleware(
        _ -> HTTP.Response(200, "ok"), validator;
        resource_metadata_url = resource_url, required_scopes = ["read"])
    proof = OAuth.create_dpop_proof(client, "GET", "https://api.example.com/resource",
        Dates.now(UTC); access_token = token.token)
    req = HTTP.Request("GET", "/resource",
        ["Authorization" => "DPoP $(token.token)", "DPoP" => proof], "")
    @test middleware(req).status == 200

    # a proof whose jwk leaks private key material must be refused (RFC 9449 4.3)
    ec_signer = OAuth.ecc_signer_from_bytes(fixture_string("ec_private.pem"), :P256)
    leaky_header = Dict{String,Any}(
        "typ" => "dpop+jwt",
        "jwk" => merge(bare_jwk, Dict{String,Any}("d" => "AAAA")),
    )
    leaky_payload = Dict{String,Any}(
        "htu" => "https://api.example.com/resource",
        "htm" => "GET",
        "iat" => Int(floor(Dates.datetime2unix(Dates.now(UTC)))),
        "jti" => OAuth.random_state(),
        "ath" => OAuth.base64url(SHA.sha256(codeunits(token.token))),
    )
    leaky_proof = OAuth.build_jws_compact(leaky_header, leaky_payload, ec_signer, :ES256)
    leaky_req = HTTP.Request("GET", "/resource",
        ["Authorization" => "DPoP $(token.token)", "DPoP" => leaky_proof], "")
    resp = middleware(leaky_req)
    @test resp.status == 401
    @test occursin("private key material", OAuth.header_value(resp.headers, "WWW-Authenticate", ""))

    malformed_headers = [
        Dict{String,Any}("typ" => 42, "jwk" => bare_jwk),
        Dict{String,Any}("typ" => "dpop+jwt", "jwk" => merge(bare_jwk, Dict{String,Any}("x" => "%%%"))),
        Dict{String,Any}("typ" => "dpop+jwt", "jwk" => merge(bare_jwk, Dict{String,Any}("kty" => 42))),
    ]
    for malformed_header in malformed_headers
        malformed_proof = OAuth.build_jws_compact(malformed_header, leaky_payload, ec_signer, :ES256)
        malformed_req = HTTP.Request(
            "GET",
            "/resource",
            ["Authorization" => "DPoP $(token.token)", "DPoP" => malformed_proof],
            "",
        )
        @test middleware(malformed_req).status == 401
    end
end

@testset "Management endpoints require an explicit authenticator" begin
    store = InMemoryTokenStore()
    # an unauthenticated introspection/revocation endpoint must be a deliberate choice
    @test_throws ArgumentError build_introspection_handler(store)
    @test_throws ArgumentError build_revocation_handler(store)
    err = try
        build_introspection_handler(store)
    catch e
        e
    end
    @test occursin("authenticator", err.msg)
    @test occursin("AllowAllAuthenticator", err.msg)
    # explicit opt-in still works
    @test build_introspection_handler(store; authenticator = AllowAllAuthenticator()) isa Function
    @test build_revocation_handler(store; authenticator = AllowAllAuthenticator()) isa Function
    basic = BasicCredentialsAuthenticator(credentials = Dict("c" => "s"))
    @test build_introspection_handler(store; authenticator = basic) isa Function
    @test build_revocation_handler(store; authenticator = basic) isa Function
end

@testset "Token endpoint refresh_token grant" begin
    rsa_pem = fixture_string("rsa_private.pem")
    issuer = JWTAccessTokenIssuer(
        issuer = "https://as.example", audience = ["https://api.example"],
        private_key = rsa_pem, alg = :RS256, kid = "k1")
    validator = TokenValidationConfig(
        issuer = "https://as.example", audience = ["https://api.example"],
        jwks = Dict("keys" => [public_jwk(issuer)]))

    form_request(body) = HTTP.Request("POST", "/token",
        ["Content-Type" => "application/x-www-form-urlencoded"], body)

    function build_endpoint(; ttl = nothing)
        code_store = InMemoryAuthorizationCodeStore()
        grant_store = InMemoryRefreshTokenGrantStore()
        cfg = TokenEndpointConfig(
            code_store = code_store,
            token_issuer = issuer,
            client_authenticator = (req, params) -> TokenEndpointClient("c1"; public = true),
            allowed_grant_types = ["authorization_code", "refresh_token"],
            refresh_grant_store = grant_store,
            refresh_token_ttl_seconds = ttl,
        )
        return build_token_endpoint(cfg), code_store, grant_store
    end

    # a refresh_grant_store is mandatory for the grant
    @test_throws ArgumentError TokenEndpointConfig(
        code_store = InMemoryAuthorizationCodeStore(), token_issuer = issuer,
        client_authenticator = (req, p) -> TokenEndpointClient("c1"),
        allowed_grant_types = ["authorization_code", "refresh_token"])

    # authorization_code now hands back a refresh token and records the grant
    handler, code_store, grant_store = build_endpoint()
    verifier = generate_pkce_verifier()
    now_time = Dates.now(UTC)
    store_authorization_code!(code_store, OAuth.AuthorizationCodeRecord(
        "code-1", "c1", "https://app/cb", ["read", "write"], "user-1",
        pkce_challenge(verifier), "S256", now_time, now_time + Dates.Hour(1),
        nothing, ["https://api.example"], Dict{String,Any}()))
    resp = handler(form_request("grant_type=authorization_code&code=code-1&redirect_uri=$(HTTP.escapeuri("https://app/cb"))&code_verifier=$(verifier.verifier)"))
    @test resp.status == 200
    body = JSON.parse(String(resp.body))
    refresh = body["refresh_token"]
    @test refresh isa String && !isempty(refresh)
    @test lookup_refresh_token_grant(grant_store, refresh) !== nothing

    # redeeming it mints a new access token carrying the original subject/scope
    resp2 = handler(form_request("grant_type=refresh_token&refresh_token=$(HTTP.escapeuri(refresh))"))
    @test resp2.status == 200
    body2 = JSON.parse(String(resp2.body))
    claims = validate_jwt_access_token(body2["access_token"], validator)
    @test claims.subject == "user-1"
    @test sort(claims.scope) == ["read", "write"]
    @test body2["resource"] == ["https://api.example"]

    # tokens are rotated: a new one is returned and the old one no longer works
    rotated = body2["refresh_token"]
    @test rotated != refresh
    replay = handler(form_request("grant_type=refresh_token&refresh_token=$(HTTP.escapeuri(refresh))"))
    @test replay.status == 400
    @test JSON.parse(String(replay.body))["error"] == "invalid_grant"
    @test handler(form_request("grant_type=refresh_token&refresh_token=$(HTTP.escapeuri(rotated))")).status == 200

    # unknown tokens and missing parameters
    @test JSON.parse(String(handler(form_request("grant_type=refresh_token&refresh_token=nope")).body))["error"] == "invalid_grant"
    @test JSON.parse(String(handler(form_request("grant_type=refresh_token")).body))["error"] == "invalid_request"

    # scope may be narrowed but never widened (RFC 6749 Section 6)
    handler2, code_store2, grant_store2 = build_endpoint()
    store_refresh_token_grant!(grant_store2, OAuth.RefreshTokenGrantRecord(
        "rt-scope", "c1", "user-2", ["read", "write"], String[], nothing,
        Dict{String,Any}(), now_time, nothing))
    narrowed = handler2(form_request("grant_type=refresh_token&refresh_token=rt-scope&scope=read"))
    @test narrowed.status == 200
    narrowed_body = JSON.parse(String(narrowed.body))
    @test narrowed_body["scope"] == "read"
    @test sort(lookup_refresh_token_grant(grant_store2, narrowed_body["refresh_token"]).scope) == ["read", "write"]
    store_refresh_token_grant!(grant_store2, OAuth.RefreshTokenGrantRecord(
        "rt-scope2", "c1", "user-2", ["read"], String[], nothing,
        Dict{String,Any}(), now_time, nothing))
    widened = handler2(form_request("grant_type=refresh_token&refresh_token=rt-scope2&scope=read+admin"))
    @test widened.status == 400
    @test JSON.parse(String(widened.body))["error"] == "invalid_scope"
    @test lookup_refresh_token_grant(grant_store2, "rt-scope2") !== nothing

    # a refresh token is bound to the client it was issued to
    handler3, _, grant_store3 = build_endpoint()
    store_refresh_token_grant!(grant_store3, OAuth.RefreshTokenGrantRecord(
        "rt-other", "other-client", "user-3", ["read"], String[], nothing,
        Dict{String,Any}(), now_time, nothing))
    mismatched = handler3(form_request("grant_type=refresh_token&refresh_token=rt-other"))
    @test mismatched.status == 400
    @test JSON.parse(String(mismatched.body))["error"] == "invalid_grant"
    @test lookup_refresh_token_grant(grant_store3, "rt-other") !== nothing

    # expiry is enforced
    handler4, _, grant_store4 = build_endpoint(ttl = 3600)
    past = now_time - Dates.Hour(2)
    store_refresh_token_grant!(grant_store4, OAuth.RefreshTokenGrantRecord(
        "rt-expired", "c1", "user-4", ["read"], String[], nothing,
        Dict{String,Any}(), past, past + Dates.Minute(1)); now = past)
    expired = handler4(form_request("grant_type=refresh_token&refresh_token=rt-expired"))
    @test expired.status == 400
    @test JSON.parse(String(expired.body))["error"] == "invalid_grant"
    @test lookup_refresh_token_grant(grant_store4, "rt-expired") === nothing

    # Rotation keeps the original absolute expiry instead of extending the
    # grant by a fresh TTL on every use.
    handler5, _, grant_store5 = build_endpoint(ttl=3600)
    absolute_expiry = now_time + Dates.Hour(1)
    store_refresh_token_grant!(grant_store5, OAuth.RefreshTokenGrantRecord(
        "rt-fixed-expiry", "c1", "user-5", ["read"], String[], nothing,
        Dict{String,Any}(), now_time, absolute_expiry); now=now_time)
    fixed_expiry_response = handler5(form_request(
        "grant_type=refresh_token&refresh_token=rt-fixed-expiry",
    ))
    fixed_expiry_body = JSON.parse(String(fixed_expiry_response.body))
    fixed_expiry_grant = lookup_refresh_token_grant(
        grant_store5,
        fixed_expiry_body["refresh_token"],
    )
    @test fixed_expiry_grant.expires_at == absolute_expiry

    # A legacy unbounded grant acquires the configured endpoint TTL when it is
    # first rotated after an upgrade.
    store_refresh_token_grant!(grant_store5, OAuth.RefreshTokenGrantRecord(
        "rt-add-expiry", "c1", "user-5", ["read"], String[], nothing,
        Dict{String,Any}(), now_time, nothing))
    added_expiry_response = handler5(form_request(
        "grant_type=refresh_token&refresh_token=rt-add-expiry",
    ))
    added_expiry_body = JSON.parse(String(added_expiry_response.body))
    added_expiry_grant = lookup_refresh_token_grant(
        grant_store5,
        added_expiry_body["refresh_token"],
    )
    @test added_expiry_grant.expires_at !== nothing
    @test added_expiry_grant.expires_at > now_time

    # without the grant in allowed_grant_types the endpoint still refuses it
    plain_cfg = TokenEndpointConfig(
        code_store = InMemoryAuthorizationCodeStore(), token_issuer = issuer,
        client_authenticator = (req, p) -> TokenEndpointClient("c1"; public = true))
    plain = build_token_endpoint(plain_cfg)
    resp_unsupported = plain(form_request("grant_type=refresh_token&refresh_token=x"))
    @test JSON.parse(String(resp_unsupported.body))["error"] == "unsupported_grant_type"

    # TokenService integrates family-aware rotation with the real token endpoint.
    service_stores = AuthorizationServerStores(MemoryStore())
    service = TokenService(service_stores; issuer)
    service_config = TokenEndpointConfig(
        service_stores,
        service;
        client_authenticator=(req, params) ->
            TokenEndpointClient("c1"; public=true),
        allowed_grant_types=["authorization_code", "refresh_token"],
    )
    service_handler = build_token_endpoint(service_config)
    service_code = OAuth.AuthorizationCodeRecord(
        "service-code",
        "c1",
        "https://app/cb",
        ["read"],
        "service-user",
        nothing,
        nothing,
        now_time,
        now_time + Dates.Hour(1),
        nothing,
        ["https://api.example"],
        Dict{String,Any}(),
    )
    store_authorization_code!(
        service_stores.authorization_codes,
        service_code;
        now=now_time,
    )
    service_response = service_handler(form_request(
        "grant_type=authorization_code&code=service-code&redirect_uri=$(HTTP.escapeuri("https://app/cb"))",
    ))
    @test service_response.status == 200
    service_body = JSON.parse(String(service_response.body))
    service_refresh = service_body["refresh_token"]
    @test startswith(service_refresh, "oauth-rt1.")
    service_rotated_response = service_handler(form_request(
        "grant_type=refresh_token&refresh_token=$(HTTP.escapeuri(service_refresh))",
    ))
    @test service_rotated_response.status == 200
    service_rotated = JSON.parse(String(service_rotated_response.body))["refresh_token"]
    @test service_rotated != service_refresh

    service_replay = service_handler(form_request(
        "grant_type=refresh_token&refresh_token=$(HTTP.escapeuri(service_refresh))",
    ))
    @test JSON.parse(String(service_replay.body))["error"] == "invalid_grant"
    service_successor = service_handler(form_request(
        "grant_type=refresh_token&refresh_token=$(HTTP.escapeuri(service_rotated))",
    ))
    @test JSON.parse(String(service_successor.body))["error"] == "invalid_grant"

    # The same service can issue and persist access tokens without enabling the
    # refresh-token grant.
    access_only_config = TokenEndpointConfig(
        service_stores,
        service;
        client_authenticator=(req, params) ->
            TokenEndpointClient("c1"; public=true),
        allowed_grant_types=["authorization_code"],
    )
    access_only_handler = build_token_endpoint(access_only_config)
    access_only_code = OAuth.AuthorizationCodeRecord(
        "access-only-code",
        "c1",
        "https://app/cb",
        ["read"],
        "service-user",
        nothing,
        nothing,
        now_time,
        now_time + Dates.Hour(1),
        nothing,
        String[],
        Dict{String,Any}(),
    )
    store_authorization_code!(
        service_stores.authorization_codes,
        access_only_code;
        now=now_time,
    )
    access_only_response = access_only_handler(form_request(
        "grant_type=authorization_code&code=access-only-code&redirect_uri=$(HTTP.escapeuri("https://app/cb"))",
    ))
    access_only_body = JSON.parse(String(access_only_response.body))
    @test access_only_response.status == 200
    @test !haskey(access_only_body, "refresh_token")
    @test lookup_access_token(service, access_only_body["access_token"]) !== nothing

    # Existing opaque refresh tokens continue through the legacy endpoint path.
    legacy_record = OAuth.RefreshTokenGrantRecord(
        "legacy-refresh",
        "c1",
        "legacy-user",
        ["read"],
        String[],
        nothing,
        Dict{String,Any}(),
        now_time,
        nothing,
    )
    store_refresh_token_grant!(service_stores.refresh_grants, legacy_record)
    legacy_response = service_handler(form_request(
        "grant_type=refresh_token&refresh_token=legacy-refresh",
    ))
    @test legacy_response.status == 200
    @test haskey(JSON.parse(String(legacy_response.body)), "refresh_token")
end
@testset "base64url matches the stdlib" begin
    # base64url is hand-rolled to stay resolvable under `--trim=safe`; it must agree
    # with the Base64 stdlib byte for byte, including at every padding boundary
    for n in 0:200
        bytes = rand(UInt8, n)
        expected = replace(replace(Base64.base64encode(bytes), "+" => "-", "/" => "_"), "=" => "")
        @test OAuth.base64url(bytes) == expected
        @test OAuth.base64urldecode(OAuth.base64url(bytes)) == bytes
    end
    @test OAuth.base64url(UInt8[]) == ""
    @test OAuth.base64urldecode("") == UInt8[]
    # padding is optional on input, and the standard alphabet is accepted
    @test OAuth.base64urldecode("aGVsbG8=") == Vector{UInt8}(codeunits("hello"))
    @test OAuth.base64urldecode("aGVsbG8") == Vector{UInt8}(codeunits("hello"))
    @test OAuth.base64urldecode(Base64.base64encode(UInt8[0xfb, 0xff, 0xfe])) == UInt8[0xfb, 0xff, 0xfe]
    # invalid input is rejected rather than silently mis-decoded
    @test_throws ArgumentError OAuth.base64urldecode("ab*d")
    @test_throws ArgumentError OAuth.base64urldecode("abcde")
end

@testset "jwk_thumbprint concrete method" begin
    bare = Dict{String,String}("kty" => "EC", "crv" => "P-256", "x" => "abc", "y" => "def")
    # the concretely-typed and dynamic methods must agree
    @test OAuth.jwk_thumbprint(bare) == OAuth.jwk_thumbprint(Dict{String,Any}(bare))
    decorated = merge(bare, Dict{String,String}("kid" => "k", "alg" => "ES256", "use" => "sig"))
    @test OAuth.jwk_thumbprint(decorated) == OAuth.jwk_thumbprint(bare)
    @test_throws ArgumentError OAuth.jwk_thumbprint(Dict{String,String}("x" => "a"))
    @test_throws ArgumentError OAuth.jwk_thumbprint(Dict{String,String}("kty" => "RSA", "n" => "a"))
    @test OAuth.jwk_has_private_material(Dict{String,String}("kty" => "EC", "d" => "x"))
    @test !OAuth.jwk_has_private_material(bare)
end

include("dpop_replay_tests.jl")

include("trim_compile_tests.jl")

@testset "take_with_timeout does not discard a late redirect" begin
    # A redirect that lands while this task is descheduled (e.g. another task held
    # the thread) must still be returned rather than reported as a timeout.
    channel = Channel{OAuth.StringParams}(1)
    params = OAuth.StringParams("code" => "abc", "state" => "s")
    put!(channel, params)
    @test OAuth.take_with_timeout(channel, 0) == params

    empty_channel = Channel{OAuth.StringParams}(1)
    @test_throws OAuthError OAuth.take_with_timeout(empty_channel, 0)

    delivered = Channel{OAuth.StringParams}(1)
    @async (sleep(0.2); put!(delivered, params))
    @test OAuth.take_with_timeout(delivered, 5) == params
end

@testset "show never prints tokens, secrets, or credentials" begin
    secret = "SECRETvalue-" * repeat("x", 40) # also a valid PKCE verifier
    now_ = Dates.now(UTC)
    store = OAuth.InMemoryRefreshTokenStore()
    public = OAuth.PublicClientConfig(client_id="c", redirect_uri="https://app.example/cb", refresh_token_store=store)
    OAuth.save_refresh_token!(public, secret)
    held = Ref(secret)
    token = OAuth.TokenResponse(JSON.parse(JSON.json(Dict("access_token" => secret, "token_type" => "Bearer",
        "refresh_token" => secret, "id_token" => secret, "provider_token" => secret))))
    device = OAuth.DeviceAuthorizationResponse(JSON.parse(JSON.json(Dict("device_code" => secret,
        "user_code" => "WDJB-MJHT", "verification_uri" => "https://id.example/device", "expires_in" => 600))))
    metadata = OAuth.AuthorizationServerMetadata(JSON.parse(JSON.json(Dict("issuer" => "https://id.example",
        "authorization_endpoint" => "https://id.example/authorize", "token_endpoint" => "https://id.example/token"))))
    issuer = OAuth.JWTAccessTokenIssuer(issuer="https://id.example", audience=["https://api.example"],
        private_key=fixture_string("rsa_private.pem"))
    issued = OAuth.IssuedAccessToken(secret, Dict{String,Any}(), ["read"], now_, now_, "c", "user", nothing)
    grant = OAuth.RefreshTokenGrantRecord(secret, "c", "user", ["read"], String[], nothing, Dict{String,Any}(), now_, nothing)
    objects = Any[
        store, public, token, device, issued, grant,
        OAuth.CallbackRefreshTokenStore(load = _ -> held[], save = (_, t) -> (held[] = t)),
        OAuth.AuthorizationSession(authorization_url="https://id.example/authorize", redirect_uri="https://app.example/cb",
            verifier=OAuth.PKCEVerifier(secret), state="state", authorization_server=metadata, resource=nothing,
            client_config=public, listener=nothing),
        OAuth.set!(OAuth.FormParams(), "refresh_token", secret),
        OAuth.ConfidentialClientConfig(client_id="c", client_secret=secret),
        OAuth.ConfidentialClientConfig(client_id="c", credential=OAuth.ClientSecretJWTAuth(secret)),
        OAuth.ConfidentialClientConfig(client_id="c", credential=OAuth.TLSClientAuth((private_key=secret,))),
        OAuth.AuthorizationCredentials("Bearer", secret),
        OAuth.IssuedTokenPair(issued, secret, grant),
        OAuth.AccessTokenRecord{Dict{String,Any}}(secret, ["read"], now_, now_, "c", "user", Dict{String,Any}(), false, nothing),
        OAuth.AuthorizationCodeRecord(secret, "c", "https://app.example/cb", ["read"], "user", nothing, nothing,
            now_, now_, nothing, String[], Dict{String,Any}()),
        OAuth.AccessTokenClaims(secret, "user", "c", ["read"], ["https://api.example"], now_, now_, Dict{String,Any}(), nothing),
        OAuth.BasicCredentialsAuthenticator(credentials=Dict("c" => secret)),
        # closures print the values they capture
        OAuth.TokenEndpointConfig(code_store=OAuth.InMemoryAuthorizationCodeStore(), token_issuer=issuer,
            client_authenticator=OAuth.client_credentials_authenticator(Dict("c" => secret))),
        OAuth.AuthorizationEndpointConfig(code_store=OAuth.InMemoryAuthorizationCodeStore(),
            redirect_uri_resolver=(_req, _client, uri) -> uri, consent_handler=(_req, _ctx) -> OAuth.grant_authorization(secret)),
    ]
    secret_bytes = join(repr.(codeunits("SECRET")), ", ") # how the secret prints inside a Vector{UInt8}
    leaks(shown) = occursin("SECRET", shown) || occursin(secret_bytes, shown)
    for x in objects
        @test !leaks(repr(x))
        @test !leaks(sprint(show, MIME"text/plain"(), x))
        @test occursin("<redacted>", repr(x))
    end
    # fields that are safe to read still print
    @test occursin("token_type=\"Bearer\"", repr(token))
    @test occursin("user_code=\"WDJB-MJHT\"", repr(device))
    @test occursin("method=:client_secret_basic", repr(OAuth.ClientSecretAuth(secret)))
    @test occursin("refresh_token=nothing", repr(OAuth.TokenResponse(JSON.parse("""{"access_token":"a","token_type":"Bearer"}"""))))
end
