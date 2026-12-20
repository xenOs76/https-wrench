# https-wrench

[![Test Coverage](https://raw.githubusercontent.com/xenOs76/https-wrench/badges/.badges/main/coverage.svg)](https://github.com/xenOs76/https-wrench/actions/workflows/codeChecks.yml)

<p align="center">
    <img width="450" alt="HTTPS Wrench Logo" src="./assets/img/https-wrench-logo.jpg"/><br />
    <i>HTTPS Wrench, a wrench not to bench</i>
</p>

**HTTPS Wrench** is a tool for maintainers of secure HTTP endpoints.\
It enables executing YAML-defined HTTPS requests, inspecting x.509 certificates,
private keys, JSON Web Tokens (JWT), and generating JSON Web Key Sets (JWKS).\
**HTTPS Wrench** was born from the desire of a disposable Bash script to become
a reliable companion for mechanics of the World Wide Web.\
`https-wrench` will, one day, have a place in the toolbox of whoever is about to migrate a DNS record from a webserver to a load
balancer, reverse proxy, Ingress Gateway, CloudFront distribution.

## Table of Contents

- [How to use](#how-to-use)
  - [HTTPS Wrench requests](#https-wrench-requests)
    - [Continuous Observability & Synthetic Probing](#continuous-observability--synthetic-probing)
    - [Kubernetes Deployment (Helm)](#kubernetes-deployment-helm)
  - [HTTPS Wrench certinfo](#https-wrench-certinfo)
  - [HTTPS Wrench jwtinfo](#https-wrench-jwtinfo)
  - [HTTPS Wrench jwks](#https-wrench-jwks)
  - [HTTPS Wrench mcp](#https-wrench-mcp)
- [Sample output](#sample-output)
- [How to install](#how-to-install)

## How to use

Check the help:

<details>
<summary>View General Help (`https-wrench -h`)</summary>

```plain
❯ https-wrench -h

HTTPS Wrench is a tool for maintainers of secure HTTP endpoints. 
It enables executing YAML-defined HTTPS requests and performing in-depth 
inspection of x.509 certificates, private keys, and JSON Web Tokens.

https-wrench provides several specialized subcommands:

requests: Execute HTTPS requests according to a structured YAML configuration, 
supporting custom CA bundles and verbose output.

certinfo: Inspect PEM-encoded certificates and keys from local files or remote 
TLS endpoints. Verify certificate chains and key pairings.

jwtinfo: Decode, inspect, and validate JSON Web Tokens (JWT) using local files 
or remote JWKS endpoints.

jwks: Generate pretty-printed JSON Web Key Sets (JWKS) from public keys for 
exposure on well-known endpoints.

mcp: Run a Model Context Protocol server on stdin/stdout for AI agent integration.

Distributed under an open-source license: https://github.com/xenOs76/https-wrench

Usage:
  https-wrench [flags]
  https-wrench [command]

Available Commands:
  certinfo    Inspect and verify x.509 certificates and keys
  completion  Generate the autocompletion script for the specified shell
  help        Help about any command
  jwks        Generate a JSON Web Key Set (JWKS) from a public key
  jwtinfo     Inspect and validate JSON Web Tokens (JWT)
  mcp         Run an MCP server for AI agent integration
  requests    Execute YAML-defined HTTPS requests

Flags:
      --config string   config file (default is $HOME/.https-wrench.yaml)
  -h, --help            help for https-wrench
      --version         Display the version

Use "https-wrench [command] --help" for more information about a command.
```

</details>

### HTTPS Wrench requests

Get the help:

<details>
<summary>View Requests Help (`https-wrench requests -h`)</summary>

```plain
❯ https-wrench requests -h

https-wrench requests is the subcommand that does HTTPS requests according to the configuration 
pointed by the --config flag.

A sample configuration can be generated as a starting point (--show-sample-config).

The Github repository has more configuration examples: 
https://github.com/xenOs76/https-wrench/tree/main/assets/examples

It also provides a JSON schema that can be used to validate new configuration files: 
https://github.com/xenOs76/https-wrench/blob/main/https-wrench.schema.json

Examples:
 https-wrench requests --show-sample-config > https-wrench-sample-config.yaml
 https-wrench requests --config https-wrench-sample-config.yaml
 https-wrench requests --config https-wrench-sample-config.yaml --format json

Usage:
  https-wrench requests [flags]

Flags:
      --ca-bundle string          Path to bundle file with CA certificates 
                                  to use for validation
  -c, --concurrency int           Maximum number of concurrent HTTP requests (1 for sequential) (default 10)
      --format string             Output format: text (human-readable) or json (machine-readable, no ANSI) (default "text")
  -h, --help                      help for requests
      --interval duration         Probe execution interval in observability mode (e.g. 15s, 30s, 1m; overrides config)
      --listen string             Address for the Prometheus metrics scrape server (e.g. :9090; overrides config)
      --log-format string         Log format in observability mode: text, json (overrides config)
      --log-level string          Log level in observability mode: debug, info, warn, error (overrides config)
      --observe                   Run in continuous observability mode (executing requests by interval and exporting metrics)
      --otlp-endpoint string      OpenTelemetry OTLP endpoint URL to push metrics to (overrides config)
      --remote-write-url string   Prometheus remote_write endpoint URL to push metrics to (overrides config)
      --show-sample-config        Show a sample YAML configuration

Global Flags:
      --config string   config file (default is $HOME/.https-wrench.yaml)
      --version         Display the version
```

</details>

Generate a sample config file:

```shell
https-wrench requests --show-sample-config > https-wrench-sample-config.yaml
```

<details>
<summary>Sample configuration file</summary>

A comprehensive sample configuration file can be found in the repository at
[`internal/cmd/embedded/config-example.yaml`](./internal/cmd/embedded/config-example.yaml).

</details>

Make the HTTPS requests defined in the YAML file:

```shell
https-wrench requests --config https-wrench-sample-config.yaml
```

Output results as machine-readable JSON (with ANSI escape sequences stripped):

```shell
https-wrench requests --config https-wrench-sample-config.yaml --format json
```

#### Continuous Observability & Synthetic Probing

`https-wrench` can run in continuous observability mode, periodically executing synthetic probe cycles and exposing metrics for scraping or pushing to remote telemetry backends:

```shell
https-wrench requests --config https-wrench-observability-httpbin.yaml --observe --interval 30s
```

<details>
<summary>View Observability Features &amp; Exported Metrics</summary>

- **Probe Health & Validation Rules**:
  - `validStatusCodes`: Define custom HTTP status codes considered successful (e.g. `[200, 204, 404]`), falling back to `200..399` when omitted.
  - `responseBodyMatchRegexp`: Regular expression that must match against the response body.
  - `responseBodyFailRegexp`: Regular expression that fails the probe if matched against the response body (negative matching).
  - `responseBodySHA256`: Expected hex-encoded SHA-256 digest of the raw response body (binary-safe, e.g. for GPG keyrings or binary artifacts).
  - `responseHeaderMatchRegexp`: Key/value regular expression rules that response headers must satisfy.
  - `responseHeaderFailRegexp`: Key/value regular expression rules that fail the probe if matched.
- **Structured Logging (`log/slog`)**:
  - Unified structured logging across runner, metrics, and scrape server, using atomic operations for logger replacement.
  - Configurable log levels (`debug`, `info`, `warn`, `error`) and output formats (`text`, `json`) via `logging` block or CLI flags (`--log-level`, `--log-format`).
  - Emits concise aggregated cycle summaries at `Info` level while keeping detailed probe evaluations at `Debug` level.
  - Dynamic file reload and `SIGHUP` immediately apply log level and format updates without dropping runner state.
- **Prometheus Scrape Server (Pull)**: Exposes metrics at `:9090/metrics` (configurable address and path).
- **Push Exporters**:
  - **Prometheus `remote_write`**: Pushes Snappy-compressed metrics directly to Prometheus, VictoriaMetrics or Grafana Alloy.
  - **OpenTelemetry (OTLP/HTTP)**: Pushes Protobuf metrics to an OpenTelemetry collector (`/v1/metrics`).
- **Exported Metrics**:
  - `https_wrench_probe_success`, `https_wrench_probe_duration_seconds`, `https_wrench_probe_last_duration_seconds`
  - `https_wrench_probe_status_code`, `https_wrench_probe_requests_total`, `https_wrench_probe_response_size_bytes`
  - `https_wrench_probe_body_matches` (with `regexp` label and match state)
  - `https_wrench_body_sha256_match` (1 for SHA-256 digest match, 0 for mismatch)
  - `https_wrench_ssl_tls_version_info`, `https_wrench_ssl_earliest_cert_expiry_seconds`
  - `https_wrench_ssl_cert_days_until_expiry`, `https_wrench_ssl_cert_valid`
  - `https_wrench_scrape_collector_duration_seconds`, `https_wrench_push_last_timestamp_seconds`, `https_wrench_push_errors_total`
- **Dynamic Configuration Reloading**:
  - Pre-cycle SHA256 config checksum detection (seamlessly handles Kubernetes ConfigMap symlink updates).
  - HTTP `POST /-/reload` endpoint on the scrape server (with credential authorization).
  - `SIGHUP` signal trapping for process reload without restart.
  - Safe reload fallback preserving the last known valid configuration if reload validation fails.
- **Example Configurations**:
  - [`assets/examples/https-wrench-observability-httpbin.yaml`](./assets/examples/https-wrench-observability-httpbin.yaml): Example probes with regex matching, TLS, and Proxy Protocol v2.
  - [`assets/examples/https-wrench-alloy-local.yaml`](./assets/examples/https-wrench-alloy-local.yaml): Local Grafana Alloy push configuration.
- **Grafana Dashboard**:
  - Production-ready Grafana dashboard available in [`assets/examples/dashboards/https-wrench.json`](./assets/examples/dashboards/https-wrench.json) (see the [Dashboards Guide](./assets/examples/dashboards/README.md)).

</details>

#### Kubernetes Deployment (Helm)

To deploy `https-wrench` in Kubernetes for continuous synthetic probing, see the companion Helm chart in [xenOs76/charts](https://github.com/xenOs76/charts).

### HTTPS Wrench certinfo

Get the help:

<details>
<summary>View Certinfo Help (`https-wrench certinfo -h`)</summary>

```plain
❯ https-wrench certinfo -h

Inspect and verify PEM encoded x.509 certificates and keys.

https-wrench certinfo can fetch certificates from a TLS endpoint, read from a PEM bundle file, and check if a 
private key matches any of the certificates.

The certificates can be verified against the system root CAs or a custom CA bundle file. 

The validation can be skipped.

If the private key is password protected, the password can be provided via the CERTINFO_PKEY_PW 
environment variable or will be prompted on stdin.

Examples:

  # Print info about local certificates and keys 
  # with optional CA and public key match validation

  https-wrench certinfo --cert-bundle ./bundle.pem --key-file ./key.pem
  https-wrench certinfo --cert-bundle ./bundle.pem
  https-wrench certinfo --key-file ./key.pem
  https-wrench certinfo --ca-bundle ./ca-bundle.pem --cert-bundle ./bundle.pem --key-file ./key.pem 

  # Print info about remote certificates 
  # with optional CA and public key match validation

  https-wrench certinfo --tls-endpoint example.com:443
  https-wrench certinfo --tls-endpoint example.com:443 --key-file ./key.pem
  https-wrench certinfo --tls-endpoint example.com:443 --cert-bundle ./bundle.pem --key-file ./key.pem
  https-wrench certinfo --tls-endpoint example.com:443 --tls-servername www.example.com
  https-wrench certinfo --tls-endpoint [2001:db8::1]:443 --tls-insecure
  https-wrench certinfo --ca-bundle ./ca-bundle.pem --tls-endpoint example.com:443

  # Print info about remote certificates 
  # with optional display of negotiated and supported TLS protocols and ciphers

  https-wrench certinfo --tls-endpoint example.com:443 --tls-info

Usage:
  https-wrench certinfo [flags]

Flags:
      --ca-bundle string        Path to bundle file with CA certificates 
                                to use for validation
      --cert-bundle string      Path to PEM Certificate bundle file
  -h, --help                    help for certinfo
      --key-file string         Path to PEM Key file
      --tls-endpoint string     TLS enabled endpoint exposing certificates to fetch. 
                                Forms: 'host:port', '[host]:port'. 
                                IPv6 addresses must be enclosed in square brackets, as in '[::1]:80'
      --tls-info                Show negotiated TLS info and probe supported protocols/ciphers
      --tls-insecure            Skip certificate validation when connecting to a TLS endpoint
      --tls-servername string   ServerName to use when connecting to an SNI enabled TLS endpoint

Global Flags:
      --config string   config file (default is $HOME/.https-wrench.yaml)
      --version         Display the version
```

</details>

Get info about a certificate and a key and see if their public keys match:

```shell
❯ https-wrench certinfo \
  --cert-bundle rsa-pkcs8-crt.pem \
  --key-file rsa-pkcs8-plaintext-private-key.pem
```

Get info about a certificate exposed by a remote TLS endpoint:

```shell
❯ https-wrench certinfo \
  --tls-endpoint repo.os76.xyz:443
```

Get info about a self signed certificate exposed by a remote TLS endpoint,
validate it against a CA certificate and check if a specific privave key has
been used to generate the certificate:

```shell
❯ https-wrench certinfo \
  --tls-endpoint localhost:9443 \
  --ca-bundle rootCA.pem \
  --key-file key.pem
```

### HTTPS Wrench jwtinfo

`jwtinfo` allows you to decode and inspect the claims of a JSON Web Token. It
can also validate the token signature if a JWKS endpoint is provided.

<details>
<summary>View Jwtinfo Help (`https-wrench jwtinfo -h`)</summary>

```plain
❯ https-wrench jwtinfo -h

Inspect and validate JSON Web Tokens (JWT) from files or remote providers.

Examples:
  export REQ_URL="https://sample.provider/oauth/token"
  export REQ_VALUES="{\"login\":\"values\"}"
  export VALIDATION_URL="https://url.to/jwks.json"

  # Read a JWT token from a local file
  https-wrench jwtinfo --token-file /var/run/secrets/kubernetes.io/serviceaccount/token

  # Request a JWT token using inline values
  https-wrench jwtinfo \
   --request-url $REQ_URL \
   --request-values-json $REQ_VALUES

  # Request a JWT token using values file
  https-wrench jwtinfo \
   --request-url $REQ_URL \
   --request-values-file request-values.json

  # Request a JWT token using request-values flag
  https-wrench jwtinfo \
   --request-url $REQ_URL \
   --request-values username=test \
   --request-values password=test \
   --request-values scope=login

  # Request and validate a JWT token 
  https-wrench jwtinfo \
   --request-url $REQ_URL \
   --request-values-json $REQ_VALUES \
   --validation-url $VALIDATION_URL

  # Request a JWT token, write it to a file and refresh it before expiration
  https-wrench jwtinfo \
   --request-url $REQ_URL \
   --request-values-json $REQ_VALUES \
   --token-output-file /tmp/token \
   --refresh

Usage:
  https-wrench jwtinfo [flags]

Flags:
  -h, --help                         help for jwtinfo
      --refresh                      Run in foreground and automatically refresh the token
      --renew-threshold float        Percentage of token lifetime to wait before refreshing (default 80)
      --request-url string           HTTP address to use for the JWT token request
      --request-values string        Key-value pairs to use for the JWT token request (e.g., key=value)
      --request-values-file string   File containing the JSON encoded values to use for the JWT token request
      --request-values-json string   JSON encoded values to use for the JWT token request
      --token-file string            File containing the JWT token
      --token-output-file string     File to write the refreshed token to
      --validation-url string        Url of the JSON Web Key Set (JWKS) to use for validating the JWT token

Global Flags:
      --config string   config file (default is $HOME/.https-wrench.yaml)
      --version         Display the version
```

</details>

Decode a token from a file:

```shell
❯ https-wrench jwtinfo --token-file mytoken.jwt
```

Request a token and save it to a file:

```shell
❯ https-wrench jwtinfo \
  --request-url https://auth.example.com/token \
  --request-values-json '{"client_id":"foo"}' \
  --token-output-file ./token.jwt
```

Request a token using key-value pairs:

```shell
❯ https-wrench jwtinfo \
  --request-url https://auth.example.com/token \
  --request-values client_id=foo \
  --request-values client_secret=bar
```

Request a token, save it to a file, and keep it refreshed until interrupted:

```shell
❯ https-wrench jwtinfo \
  --request-url https://auth.example.com/token \
  --request-values-json '{"client_id":"foo"}' \
  --token-output-file ./token.jwt \
  --renew-threshold 90 \
  --refresh
```

### HTTPS Wrench jwks

`jwks` generates a public JSON Web Key Set from a PEM-encoded public key. This
is useful for exposing your public keys at a `.well-known/jwks.json` endpoint.

<details>
<summary>View Jwks Help (`https-wrench jwks -h`)</summary>

```plain
❯ https-wrench jwks -h

Generate a pretty-printed JSON Web Key Set (JWKS) from a public key file.

The generated JWKS contains only public key parameters and is safe
to be exposed (e.g. at a /.well-known/jwks.json endpoint).

Examples:
  # Generate a public JWKS from an RSA public key
  https-wrench jwks --public-key-file rsa-public.pem

  # Generate a public JWKS with a custom Key ID (kid)
  https-wrench jwks --public-key-file ec-public.pem --kid "my-custom-key-id"

Usage:
  https-wrench jwks [flags]

Flags:
  -h, --help                     help for jwks
      --kid string               Optional explicit Key ID (kid) to use. If not provided, a SHA-256-derived ID is generated.
      --public-key-file string   File containing the PEM-encoded public key

Global Flags:
      --config string   config file (default is $HOME/.https-wrench.yaml)
      --version         Display the version
```

</details>

Generate a JWKS with a SHA-256-derived KID:

```shell
❯ https-wrench jwks --public-key-file public.pem
```

### HTTPS Wrench mcp

`mcp` runs a Model Context Protocol server on stdin/stdout. Connect it from
Cursor, Claude Desktop, or other MCP clients to author `requests` YAML, validate
configs, build CLI commands, and run https-wrench operations directly.

```shell
https-wrench mcp
```

Cursor configuration example:

```json
{
  "mcpServers": {
    "https-wrench": {
      "command": "https-wrench",
      "args": ["mcp"]
    }
  }
}
```

**Resources:** JSON schema, sample config, example YAML files, and subcommand
cheat sheets (`https-wrench://schema`, `https-wrench://sample-config`,
`https-wrench://examples/{name}`, `https-wrench://docs/{requests,certinfo,jwtinfo,jwks}`).

**Prompts:** Parameterized guidance and recommended `--format json` CLI execution
commands for all subcommands (`author_requests_config`, `inspect_certificate`,
`inspect_jwt`, `generate_jwks`).

**Tools (assist):** `validate_requests_config`, `requests_config_template`,
`build_cli_command` (defaults to `--format json` for machine-readable output;
all tool descriptions provide `--format json` CLI examples).

**Tools (execution):** `run_requests`, `certinfo`, `jwtinfo`, `generate_jwks`
(all return structured JSON results and reference equivalent `--format json` CLI commands).
Encrypted private keys for `certinfo` require the `CERTINFO_PKEY_PW` environment
variable (no interactive prompt under MCP).

## Sample output

<details>
<summary>HTTPS Wrench requests, sample configuration output</summary>
<img alt="HTTPS Wrench requests - sample config output" src="https://github.com/xenOs76/https-wrench/blob/main/assets/img/https-wrench_requests_sample-config.png">
</details>

<details>
<summary>HTTPS Wrench requests, sample requests against a K3s cluster</summary>
<img alt="HTTPS Wrench - k3s output" src="https://github.com/xenOs76/https-wrench/blob/main/assets/img/https-wrench_requests_k3s.png">
</details>

<details>
<summary>HTTPS Wrench certinfo, certificate and key</summary>
<img alt="HTTPS Wrench certinfo - certificate and key" src="https://github.com/xenOs76/https-wrench/blob/main/assets/img/https-wrench_certinfo_cert_and_key.png">
</details>

<details>
<summary>HTTPS Wrench certinfo, TLS Endpoint</summary>
<img alt="HTTPS Wrench certinfo - TLS Endpoint" src="https://github.com/xenOs76/https-wrench/blob/main/assets/img/https-wrench_certinfo_tls_endpoint.png">
</details>

<details>
<summary>HTTPS Wrench jwtinfo, request token</summary>
<img alt="HTTPS Wrench jwtinfo - Request Token" src="https://github.com/xenOs76/https-wrench/blob/main/assets/img/https-wrench_jwtinfo_request_token.png">
</details>

<details>
<summary>HTTPS Wrench jwtinfo, read token and validate</summary>
<img alt="HTTPS Wrench jwtinfo - Read Token" src="https://github.com/xenOs76/https-wrench/blob/main/assets/img/https-wrench_jwtinfo_read_validate_token.png">
</details>

## How to install

<details>
<summary>Go install</summary>

### Go install

HTTPS Wrench is "go gettable", so it can be installed with the following
command:

```shell
go install github.com/xenos76/https-wrench@latest
```

</details>
<details>
<summary>Manual download</summary>

### Manual download

Release binaries and DEB, RPM, APK packages can be downloaded from the
[repo's releases section](https://github.com/xenOs76/https-wrench/releases).\
Binaries and packages are built for Linux and MacOS, `amd64` and `arm64`.

</details>
<details>
<summary>APT (Debian / Ubuntu)</summary>

### APT (Debian / Ubuntu)

Configure the signed repository (see [repo.os76.xyz](https://repo.os76.xyz)):

```shell
sudo rm -f /etc/apt/sources.list.d/os76.list
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://repo.os76.xyz/keys/os76-repo.gpg | sudo tee /etc/apt/keyrings/os76-repo.gpg >/dev/null
cat <<'EOF' | sudo tee /etc/apt/sources.list.d/os76.sources >/dev/null
Types: deb
URIs: https://repo.os76.xyz/apt
Suites: stable
Components: main
Signed-By: /etc/apt/keyrings/os76-repo.gpg
EOF
sudo apt-get update && sudo apt-get install -y https-wrench
```

</details>
<details>
<summary>YUM / DNF (RHEL / Rocky / Fedora)</summary>

### YUM / DNF (RHEL / Rocky / Fedora)

Configure the signed repository (see [repo.os76.xyz](https://repo.os76.xyz)):

```shell
cat <<'EOF' | sudo tee /etc/yum.repos.d/os76.repo >/dev/null
[os76]
name=OS76 Yum Repo
baseurl=https://repo.os76.xyz/yum/$basearch/
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=https://repo.os76.xyz/keys/os76-repo.asc
EOF
sudo dnf makecache && sudo dnf install -y https-wrench
```

</details>
<details>
<summary>APK (Alpine Linux)</summary>

### APK (Alpine Linux)

Configure the signed repository (see [repo.os76.xyz](https://repo.os76.xyz)):

```shell
sudo curl -fsSL https://repo.os76.xyz/keys/repo@os76.xyz.rsa.pub \
  -o /etc/apk/keys/repo@os76.xyz.rsa.pub
echo "https://repo.os76.xyz/apk" | sudo tee -a /etc/apk/repositories >/dev/null
sudo apk update && sudo apk add https-wrench
```

</details>
<details>
<summary>Docker image</summary>

### Docker image

Generate the config:

```shell
docker run --rm ghcr.io/xenos76/https-wrench:latest -h

docker run --rm ghcr.io/xenos76/https-wrench:latest --show-sample-config > sample-wrench.yaml
```

Run the `requests` command:

```shell
docker run  -v $(pwd)/sample-wrench.yaml:/https-wrench.yaml  --rm ghcr.io/xenos76/https-wrench:latest --config /https-wrench.yaml requests
```

</details>
<details>
<summary>Homebrew</summary>

### Homebrew

Add Os76 Homebrew repository:

```shell
brew tap xenos76/tap
```

Install `https-wrench`:

```shell
brew install --casks https-wrench
```

</details>
<details>
<summary>Nix/NUR</summary>

### Nix/NUR

Nix users can use the following Nur repository to access `https-wrench`:
[https://github.com/xenOs76/nur-packages](https://github.com/xenOs76/nur-packages).\
The repository is not listed yet in the general
[Nix User Repository](https://github.com/nix-community/NUR) so the following
methods can be used to install the package.

Set a Nix channel:

```shell
nix-channel --add https://github.com/xenos76/nur-packages/archive/main.tar.gz nur-os76
nix-channel --update
```

and add the package to a Nix shell:

```shell
nix-shell -p '(import <nur-os76> { pkgs = import <nixpkgs> {}; }).https-wrench'
```

Or use a `flake.nix` like the one from the
[nix-shell](/assets/examples/nix-shell) example to achieve a similar result:

```nix
{
  description = "Flake to fetch https-wrench from xenos76's NUR repo";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    nur-os76.url = "github:xenos76/nur-packages";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = {
    self,
    nixpkgs,
    nur-os76,
    flake-utils,
  }:
    flake-utils.lib.eachDefaultSystem (
      system: let
        pkgs = import nixpkgs {
          inherit system;
        };

        https-wrench = pkgs.callPackage (nur-os76 + "/pkgs/https-wrench") {};
      in {
        packages.default = https-wrench;

        devShells.default = pkgs.mkShell {
          name = "HTTPS-Wrench-Demo";
          packages = [
            https-wrench
            pkgs.gum
          ];
          shellHook = ''
            gum format --theme tokyo-night -- "# HTTPS-Wrench Nix shell" "**https-wrench** *version*: \`$(https-wrench --version)\`"
          '';
        };
      }
    );
}
```

NixOS users could use a
[flake like this](https://raw.githubusercontent.com/xenOs76/nixos-configs/refs/heads/main/flake.nix)
to fetch the package.

</details>

<details>
<summary>Verify Release Provenance</summary>

### Verify Release Provenance

Release packages (`.deb`, `.rpm`, `.apk`) and `*_checksums.txt` published on GitHub Releases include SLSA build provenance attestations generated by `actions/attest-build-provenance`. Verify downloaded artifacts with the [GitHub CLI](https://cli.github.com/):

```shell
VERSION="0.18.0"
# Verify the checksums file attestation, then verify the downloaded package digest:
gh attestation verify "https-wrench_${VERSION}_checksums.txt" --repo xenOs76/https-wrench
sha256sum --ignore-missing -c "https-wrench_${VERSION}_checksums.txt"

# Or verify a downloaded package (.deb, .rpm, .apk) directly:
gh attestation verify "https-wrench_${VERSION}_linux_amd64.deb" --repo xenOs76/https-wrench
```

#### Container Images (Cosign)

Container images published to `ghcr.io/xenos76/https-wrench` are signed with [Cosign](https://docs.sigstore.dev/cosign/verifying/verify/) using GitHub Actions OIDC keyless signing:

```shell
VERSION="0.18.0"
cosign verify "ghcr.io/xenos76/https-wrench:${VERSION}" \
  --certificate-oidc-issuer="https://token.actions.githubusercontent.com" \
  --certificate-identity-regexp="^https://github\.com/xenOs76/https-wrench/\.github/workflows/release\.yml@refs/tags/"
```

</details>
