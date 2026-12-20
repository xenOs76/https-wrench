//nolint:revive
package requests

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/pires/go-proxyproto"
	"github.com/xenos76/https-wrench/internal/certinfo"
	"github.com/xenos76/https-wrench/internal/view"
	"golang.org/x/sync/errgroup"
)

const (
	httpUserAgent                         = "https-wrench-request"
	httpClientDefaultMethod               = "GET"
	httpClientDefaultScheme               = "https"
	httpClientTimeout       time.Duration = 30 * time.Second
	httpClientKeepalive     time.Duration = 30 * time.Second

	transportMaxIdleConns          int           = 100
	transportIdleConnTimeout       time.Duration = 30 * time.Second
	transportTLSHandshakeTimeout   time.Duration = 30 * time.Second
	transportResponseHeaderTimeout time.Duration = 30 * time.Second
	transportExpectContinueTimeout time.Duration = 1 * time.Second

	proxyProtoDefaultSrcIPv4 = "192.0.2.1"
	proxyProtoDefaultSrcIPv6 = "2001:db8::1"
	proxyProtoDefaultSrcPort = 54321

	emptyString = ""

	// DefaultRequestsConcurrency is the default number of concurrent requests.
	DefaultRequestsConcurrency = 10
)

var allowedHTTPMethods = map[string]string{
	"GET":     http.MethodGet,
	"HEAD":    http.MethodHead,
	"POST":    http.MethodPost,
	"PUT":     http.MethodPut,
	"PATCH":   http.MethodPatch,
	"DELETE":  http.MethodDelete,
	"CONNECT": http.MethodConnect,
	"OPTIONS": http.MethodOptions,
	"TRACE":   http.MethodTrace,
}

var contentTypeMatchingItems = []struct {
	language string
	regexp   string
}{
	{"html", "(?i)text/html"},
	{"json", "(?i)application/json"},
	{"csv", "(?i)text/csv"},
	{"yaml", "(?i)(application|text)/(yaml|x-yaml)"},
	{"xml", "(?i)(application|text)/xml"},
	{"javascript", "(?i)text/javascript"},
	{"css", "(?i)text/css"},
}

type (
	// URI represents a partial URL path (e.g. /index.html).
	URI string
	// ResponseHeader represents a formatted string of HTTP response headers.
	ResponseHeader string
)

// Host represents a target hostname and a list of URIs to request on that host.
type Host struct {
	Name    string `mapstructure:"name"`
	URIList []URI  `mapstructure:"uriList"`
}

// RequestHeader represents a single HTTP header key-value pair.
type RequestHeader struct {
	Key   string `mapstructure:"key"`
	Value string `mapstructure:"value"`
}

// RequestConfig defines the configuration for a single HTTP request set.
type RequestConfig struct {
	// Name is a descriptive name for this request configuration.
	Name string `mapstructure:"name"`
	// ClientTimeout is the timeout in seconds for the HTTP client.
	ClientTimeout int `mapstructure:"clientTimeout"`
	// UserAgent is the custom User-Agent string to use for the request.
	UserAgent string `mapstructure:"userAgent"`
	// TransportOverrideURL is an optional address to connect to instead of the target host.
	TransportOverrideURL string `mapstructure:"transportOverrideUrl"`
	// EnableProxyProtocolV2 enables PROXY protocol v2 headers for the connection.
	EnableProxyProtocolV2 bool `mapstructure:"enableProxyProtocolV2"`
	// Insecure skips TLS certificate verification.
	Insecure bool `mapstructure:"insecure"`
	// FollowRedirects indicates if HTTP redirects should be followed. Defaults to false.
	FollowRedirects bool `mapstructure:"followRedirects"`
	// RequestDebug enables dumping the outgoing HTTP request.
	RequestDebug bool `mapstructure:"requestDebug"`
	// RequestHeaders is a slice of custom HTTP headers to include in the request.
	RequestHeaders []RequestHeader `mapstructure:"requestHeaders"`
	// RequestMethod is the HTTP method to use (GET, POST, etc.).
	RequestMethod string `mapstructure:"requestMethod"`
	// RequestBody is the body of the HTTP request.
	RequestBody string `mapstructure:"requestBody"`
	// ResponseDebug enables dumping the incoming HTTP response.
	ResponseDebug bool `mapstructure:"responseDebug"`
	// ResponseHeadersFilter is a list of header keys to display in the output.
	ResponseHeadersFilter []string `mapstructure:"responseHeadersFilter"`
	// ResponseBodyMatchRegexp is a regular expression to match against the response body.
	ResponseBodyMatchRegexp string `mapstructure:"responseBodyMatchRegexp"`
	// ResponseBodyFailRegexp is a regular expression that causes the probe to fail if it matches the response body.
	ResponseBodyFailRegexp string `mapstructure:"responseBodyFailRegexp"`
	// ResponseBodySHA256 is an expected hex-encoded SHA-256 digest of the raw response body (binary-safe).
	ResponseBodySHA256 string `mapstructure:"responseBodySHA256"`
	// ResponseHeaderMatchRegexp is a map of header names to regular expressions that must match response headers.
	ResponseHeaderMatchRegexp map[string]string `mapstructure:"responseHeaderMatchRegexp"`
	// ResponseHeaderFailRegexp is a map of header names to regular expressions that fail the probe if matched.
	ResponseHeaderFailRegexp map[string]string `mapstructure:"responseHeaderFailRegexp"`
	// ValidStatusCodes is an optional list of HTTP status codes considered successful.
	// When omitted or empty, defaults to 200..399.
	ValidStatusCodes []int `mapstructure:"validStatusCodes"`
	// PrintResponseBody indicates if the response body should be printed to the output.
	PrintResponseBody bool `mapstructure:"printResponseBody"`
	// PrintResponseHeaders indicates if the response headers should be printed to the output.
	PrintResponseHeaders bool `mapstructure:"printResponseHeaders"`
	// PrintResponseCertificates indicates if the response TLS certificates should be printed.
	PrintResponseCertificates bool `mapstructure:"printResponseCertificates"`
	// ResponseCertificatesFilter is a list of filters mapping certificate chain indices
	// (0 for leaf, 1, 2, etc. for intermediates/roots) to specific fields that should be printed.
	// Valid fields include: "Subject", "DNSNames", "Issuer", "NotBefore", "NotAfter",
	// "Expiration", "IsCA", "AuthorityKeyId", "SubjectKeyId", "PublicKeyAlgorithm",
	// "SignatureAlgorithm", "SerialNumber", and "Fingerprint SHA-256".
	ResponseCertificatesFilter []map[int][]string `mapstructure:"responseCertificatesFilter"`
	// Hosts is a list of target hosts and their URIs.
	Hosts []Host `mapstructure:"hosts"`
}

// RequestHTTPClient wraps an http.Client with additional configuration for requests.
type RequestHTTPClient struct {
	client             *http.Client
	method             string
	enableProxyProtoV2 bool
	transportAddress   string
}

// ResponseData holds the results and metadata of an executed HTTP request.
type ResponseData struct {
	// Request is the original configuration for the executed request.
	Request RequestConfig
	// TransportAddress is the network address the request was sent to.
	TransportAddress string
	// URL is the full URL requested.
	URL string
	// ResponseBody is the content of the HTTP response.
	ResponseBody string
	// ResponseContentType indicates the language/type of the response body.
	ResponseContentType string
	// ResponseBodyRegexpMatched indicates if the response body matched the configured regexp.
	ResponseBodyRegexpMatched bool
	// ResponseBodyFailRegexpMatched indicates if the response body matched the configured fail regexp.
	ResponseBodyFailRegexpMatched bool
	// ResponseBodySHA256 is the lowercase hex-encoded SHA-256 digest computed over raw response body bytes.
	ResponseBodySHA256 string
	// ResponseBodySHA256Matched indicates if the response body SHA-256 matched the configured expected digest.
	ResponseBodySHA256Matched bool
	// ResponseHeaderMatchRegexpMatched indicates if response headers matched configured regexps.
	ResponseHeaderMatchRegexpMatched *bool
	// ResponseHeaderFailRegexpMatched indicates if response headers matched configured fail regexps.
	ResponseHeaderFailRegexpMatched *bool
	// TransferredBytes is the actual number of response body bytes read from the connection.
	TransferredBytes int64
	// Response is the raw HTTP response object.
	Response *http.Response
	// Error is any error encountered during the request.
	Error error
	// Duration is the round-trip duration of the HTTP request.
	Duration time.Duration
}

// RequestsMetaConfig holds the global configuration and the list of requests to execute.
type RequestsMetaConfig struct {
	// RequestDebug enables global request debugging.
	RequestDebug bool
	// RequestVerbose enables global verbose output.
	RequestVerbose bool
	// CACertsPool is the certificate pool used for validating server certificates.
	CACertsPool *x509.CertPool
	// Concurrency limits the number of concurrent requests executing simultaneously.
	Concurrency int `mapstructure:"concurrency"`
	// Requests is the list of request configurations to execute.
	Requests []RequestConfig `mapstructure:"requests"`
}

// NewRequestsMetaConfig creates a new RequestsMetaConfig with the system's certificate pool.
func NewRequestsMetaConfig() (*RequestsMetaConfig, error) {
	defaultCertPool, err := x509.SystemCertPool()
	if err != nil {
		return nil, err
	}

	c := RequestsMetaConfig{
		CACertsPool: defaultCertPool,
	}

	return &c, nil
}

// SetVerbose sets the verbosity level for the requests.
func (r *RequestsMetaConfig) SetVerbose(b bool) *RequestsMetaConfig {
	r.RequestVerbose = b
	return r
}

// SetDebug sets the debug level for the requests.
func (r *RequestsMetaConfig) SetDebug(b bool) *RequestsMetaConfig {
	r.RequestDebug = b
	return r
}

// SetConcurrency sets the maximum concurrency level for executing requests.
func (r *RequestsMetaConfig) SetConcurrency(n int) *RequestsMetaConfig {
	r.Concurrency = n
	return r
}

// SetCaPoolFromYAML loads a CA certificate pool from a PEM-encoded string.
func (r *RequestsMetaConfig) SetCaPoolFromYAML(s string) error {
	if s != "" {
		certsPool, err := certinfo.GetRootCertsFromString(s)
		if err != nil {
			return fmt.Errorf("unable to create CA Certs Pool from YAML: %w", err)
		}

		r.CACertsPool = certsPool
	}

	return nil
}

// SetCaPoolFromFile loads a CA certificate pool from a PEM file.
func (r *RequestsMetaConfig) SetCaPoolFromFile(filePath string, fileReader certinfo.Reader) error {
	if filePath != "" {
		caCertsPool, err := certinfo.GetRootCertsFromFile(
			filePath,
			fileReader,
		)
		if err != nil {
			return err
		}

		r.CACertsPool = caCertsPool
	}

	return nil
}

// SetRequests sets the list of request configurations.
func (r *RequestsMetaConfig) SetRequests(requests []RequestConfig) *RequestsMetaConfig {
	r.Requests = requests
	return r
}

// Execute runs all configured HTTP requests and returns the structured Result and response map.
func (r *RequestsMetaConfig) Execute(ctx context.Context) (*Result, map[string][]ResponseData, error) {
	return r.ExecuteWithWriter(ctx, io.Discard)
}

const sha256HexLength = 64

// ValidateResponseBodySHA256 checks that a configured responseBodySHA256 value is a 64-character hex string.
// An empty string means no digest expectation is configured; whitespace-only or malformed values fail validation.
func ValidateResponseBodySHA256(digest string) error {
	if digest == "" {
		return nil
	}

	trimmed := strings.TrimSpace(digest)
	if len(trimmed) != sha256HexLength {
		return fmt.Errorf("%w (%q)", ErrInvalidBodySHA256, digest)
	}

	if _, err := hex.DecodeString(trimmed); err != nil {
		return fmt.Errorf("%w (%q): %w", ErrInvalidBodySHA256, digest, err)
	}

	return nil
}

// ValidateRequestConfigs validates request-level invariants across all configured requests.
func ValidateRequestConfigs(requests []RequestConfig) error {
	if err := validateUniqueRequestNames(requests); err != nil {
		return err
	}

	for _, reqCfg := range requests {
		if err := ValidateResponseBodySHA256(reqCfg.ResponseBodySHA256); err != nil {
			return fmt.Errorf("request %q: %w", reqCfg.Name, err)
		}
	}

	return nil
}

// validateUniqueRequestNames ensures that no two configured requests share the same name.
func validateUniqueRequestNames(requests []RequestConfig) error {
	seenNames := make(map[string]struct{}, len(requests))
	for _, reqCfg := range requests {
		if _, exists := seenNames[reqCfg.Name]; exists {
			return &DuplicateRequestNameError{Name: reqCfg.Name}
		}

		seenNames[reqCfg.Name] = struct{}{}
	}

	return nil
}

// requestLimiter manages concurrency limits and synchronized terminal output.
type requestLimiter struct {
	sem      chan struct{}
	writerMu sync.Mutex
}

// newRequestLimiter constructs a requestLimiter with a buffered token channel of capacity limit.
func newRequestLimiter(limit int) *requestLimiter {
	if limit <= 0 {
		limit = DefaultRequestsConcurrency
	}

	return &requestLimiter{
		sem: make(chan struct{}, limit),
	}
}

// acquire requests a concurrency token from the limiter or blocks until available or ctx is canceled.
func (l *requestLimiter) acquire(ctx context.Context) error {
	if l == nil {
		return nil
	}

	select {
	case l.sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// release returns a concurrency token back to the limiter.
func (l *requestLimiter) release() {
	if l == nil {
		return
	}

	<-l.sem
}

// writeOutput safely writes data to w, protecting concurrent writes if limiter is non-nil.
func (l *requestLimiter) writeOutput(w io.Writer, data []byte) {
	if l == nil {
		_, _ = w.Write(data)
		return
	}

	l.writerMu.Lock()
	defer l.writerMu.Unlock()

	_, _ = w.Write(data)
}

// limit returns the concurrency capacity of the limiter, or 0 if nil.
func (l *requestLimiter) limit() int {
	if l == nil {
		return 0
	}

	return cap(l.sem)
}

// indexedResult pairs a request name with its produced response data slice.
type indexedResult struct {
	name string
	data []ResponseData
}

// executeRequestsSequentially runs all requests in sequence without concurrency.
func (r *RequestsMetaConfig) executeRequestsSequentially(
	ctx context.Context,
	w io.Writer,
) (map[string][]ResponseData, error) {
	responseDataMap := make(map[string][]ResponseData, len(r.Requests))

	for _, reqCfg := range r.Requests {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		responseDataList, err := processHTTPRequestsByHost(ctx, w, reqCfg, r.CACertsPool, r.RequestVerbose)
		if err != nil {
			return nil, err
		}

		responseDataMap[reqCfg.Name] = responseDataList
	}

	return responseDataMap, nil
}

// executeRequestsConcurrently runs configured requests concurrently up to concurrency workers.
func (r *RequestsMetaConfig) executeRequestsConcurrently(
	ctx context.Context,
	w io.Writer,
	concurrency int,
) (map[string][]ResponseData, error) {
	limiter := newRequestLimiter(concurrency)
	results := make([]indexedResult, len(r.Requests))

	g, gCtx := errgroup.WithContext(ctx)

	for i, reqCfg := range r.Requests {
		g.Go(func() error {
			data, err := processHTTPRequestsByHost(gCtx, w, reqCfg, r.CACertsPool, r.RequestVerbose, limiter)
			if err != nil {
				return err
			}

			results[i] = indexedResult{
				name: reqCfg.Name,
				data: data,
			}

			return nil
		})
	}

	if err := g.Wait(); err != nil {
		return nil, err
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	responseDataMap := make(map[string][]ResponseData, len(r.Requests))

	for _, res := range results {
		if res.name != "" {
			responseDataMap[res.name] = res.data
		}
	}

	return responseDataMap, nil
}

// ExecuteWithWriter runs all configured HTTP requests, writing debug output to w.
func (r *RequestsMetaConfig) ExecuteWithWriter(ctx context.Context, w io.Writer) (*Result, map[string][]ResponseData, error) {
	if w == nil {
		w = io.Discard
	}

	if err := ValidateRequestConfigs(r.Requests); err != nil {
		return nil, nil, err
	}

	concurrency := r.Concurrency
	if concurrency <= 0 {
		concurrency = DefaultRequestsConcurrency
	}

	var (
		responseDataMap map[string][]ResponseData
		err             error
	)

	if concurrency == 1 || len(r.Requests) == 0 {
		responseDataMap, err = r.executeRequestsSequentially(ctx, w)
	} else {
		responseDataMap, err = r.executeRequestsConcurrently(ctx, w, concurrency)
	}

	if err != nil {
		return nil, nil, err
	}

	result, err := BuildResult(responseDataMap, r)
	if err != nil {
		return nil, nil, err
	}

	return result, responseDataMap, nil
}

// PrintCmd prints a header for the requests execution if verbose mode is enabled.
func (r *RequestsMetaConfig) PrintCmd(w io.Writer) {
	if r.RequestVerbose && w != nil {
		_ = view.Render(w, view.Doc{
			Nodes: []view.Node{
				view.Blank{},
				view.Banner{Text: "Requests"},
				view.Blank{},
			},
		}, view.Options{ForceColor: true})
	}
}

// PrintTitle prints the request name and transport override information if verbose mode is enabled.
//
//nolint:revive
func (r *RequestConfig) PrintTitle(w io.Writer, isVerbose bool) {
	if isVerbose && w != nil {
		kids := make([]view.Node, 0, 1)
		if r.TransportOverrideURL != "" {
			kids = append(kids, view.KV{Key: "Via", Value: r.TransportOverrideURL, Tone: view.ToneURL})
		}

		_ = view.Render(w, view.Doc{
			Nodes: []view.Node{
				view.Section{
					Title: fmt.Sprintf("Request: %s", r.Name),
					Level: 1,
					Kids:  kids,
				},
			},
		}, view.Options{ForceColor: true})
	}
}

// PrintRequestDebug dumps the HTTP request to the provided writer if request debug is enabled.
func (r *RequestConfig) PrintRequestDebug(w io.Writer, req *http.Request) error {
	if req == nil {
		return errors.New("nil pointer to http.Request")
	}

	if r.RequestDebug {
		reqDump, err := httputil.DumpRequestOut(req, true)
		if err != nil {
			fmt.Fprintf(w, "Warning: failed to dump request: %v\n", err)
			return err
		}

		_, err = fmt.Fprintf(w, "Requesting url: %s\nRequest dump:\n%s\n", req.URL, string(reqDump))

		return err
	}

	return nil
}

// PrintResponseDebug dumps the HTTP response and TLS information to the provided writer if response debug is enabled.
//
//nolint:revive
func (r *RequestConfig) PrintResponseDebug(w io.Writer, resp *http.Response) {
	if resp == nil {
		return
	}

	if r.ResponseDebug {
		respDump, err := httputil.DumpResponse(resp, true)
		if err != nil {
			fmt.Fprintf(w, "Warning: failed to dump response: %v\n", err)
			return
		}

		fmt.Fprintf(w, "Requested url: %s\n", resp.Request.URL)
		fmt.Fprintf(w, "Response dump:\n%s\n", string(respDump))

		r.printTLSInfo(w, resp.TLS)
	}
}

// printTLSInfo formats and prints the TLS connection state information to the provided writer.
func (r *RequestConfig) printTLSInfo(w io.Writer, tlsState *tls.ConnectionState) {
	if tlsState == nil {
		fmt.Fprintln(w, "TLS: Not available (non-TLS connection)")
		return
	}

	fmt.Fprintln(w, "TLS:")
	fmt.Fprintf(w, "Version: %v\n", TLSVersionName(tlsState.Version))
	fmt.Fprintf(w, "CipherSuite: %v\n", cipherSuiteName(tlsState.CipherSuite))
	fmt.Fprintf(w, "Key Exchange: %v\n", tlsState.CurveID)

	for i, cert := range tlsState.PeerCertificates {
		fmt.Fprintf(w, "Certificate %d:\n", i)
		certinfo.PrintCertInfo(cert, 1, w)
	}

	for i, chain := range tlsState.VerifiedChains {
		fmt.Fprintf(w, "Verified Chain %d:\n", i)

		for j, cert := range chain {
			fmt.Fprintf(w, " Cert %d:\n", j)
			certinfo.PrintCertInfo(cert, 2, w)
		}
	}
}

// NewRequestHTTPClient creates a new RequestHTTPClient with default transport settings.
func NewRequestHTTPClient() *RequestHTTPClient {
	tlsConfig := &tls.Config{}
	httpClient := &http.Client{
		Transport: &http.Transport{
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          transportMaxIdleConns,
			IdleConnTimeout:       transportIdleConnTimeout,
			TLSHandshakeTimeout:   transportTLSHandshakeTimeout,
			ResponseHeaderTimeout: transportResponseHeaderTimeout,
			ExpectContinueTimeout: transportExpectContinueTimeout,
			TLSClientConfig:       tlsConfig,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Timeout: httpClientTimeout,
	}

	requestClient := RequestHTTPClient{client: httpClient}

	return &requestClient
}

// SetServerName sets the ServerName for SNI in the TLS configuration.
func (rc *RequestHTTPClient) SetServerName(serverName string) (*RequestHTTPClient, error) {
	if rc.client == nil {
		return nil, ErrNilClient
	}

	if serverName == emptyString {
		return nil, &EmptyArgError{Name: "serverName"}
	}

	if strings.Contains(serverName, "://") {
		return nil, &ServerNameURLError{Value: serverName}
	}

	transport, ok := rc.client.Transport.(*http.Transport)
	if !ok {
		return nil, &WrongTransportError{Got: rc.client.Transport}
	}

	tr := transport.Clone()
	tr.TLSClientConfig.ServerName = serverName

	rc.client = &http.Client{
		Transport:     tr,
		CheckRedirect: rc.client.CheckRedirect,
		Timeout:       rc.client.Timeout,
	}

	return rc, nil
}

// SetCACertsPool sets the CA certificate pool for the HTTP transport.
func (rc *RequestHTTPClient) SetCACertsPool(caPool *x509.CertPool) (*RequestHTTPClient, error) {
	if rc.client == nil {
		return nil, ErrNilClient
	}

	if caPool == nil {
		systemCertPool, err := x509.SystemCertPool()
		if err != nil {
			return nil, fmt.Errorf("SetCACertsPool error: %w ", err)
		}

		caPool = systemCertPool
	}

	transport, ok := rc.client.Transport.(*http.Transport)
	if !ok {
		return nil, &WrongTransportError{Got: rc.client.Transport}
	}

	tr := transport.Clone()
	tr.TLSClientConfig.RootCAs = caPool

	rc.client = &http.Client{
		Transport:     tr,
		CheckRedirect: rc.client.CheckRedirect,
		Timeout:       rc.client.Timeout,
	}

	return rc, nil
}

// SetInsecureSkipVerify sets whether to skip TLS certificate verification.
func (rc *RequestHTTPClient) SetInsecureSkipVerify(isInsecure bool) (*RequestHTTPClient, error) {
	if rc.client == nil {
		return nil, ErrNilClient
	}

	transport, ok := rc.client.Transport.(*http.Transport)
	if !ok {
		return nil, &WrongTransportError{Got: rc.client.Transport}
	}

	tr := transport.Clone()
	tr.TLSClientConfig.InsecureSkipVerify = isInsecure

	rc.client = &http.Client{
		Transport:     tr,
		CheckRedirect: rc.client.CheckRedirect,
		Timeout:       rc.client.Timeout,
	}

	return rc, nil
}

// SetMethod sets the HTTP method for the client.
func (rc *RequestHTTPClient) SetMethod(method string) (*RequestHTTPClient, error) {
	if method == emptyString {
		rc.method = httpClientDefaultMethod
		return rc, nil
	}

	m := strings.ToUpper(method)

	if _, ok := allowedHTTPMethods[m]; ok {
		rc.method = m
		return rc, nil
	}

	return rc, fmt.Errorf("%s: %w", method, ErrMethodNotFound)
}

// SetTransportOverride sets a dialer override to connect to a specific transport address.
func (rc *RequestHTTPClient) SetTransportOverride(transportURL string) (*RequestHTTPClient, error) {
	if transportURL == emptyString {
		return rc, nil
	}

	if rc.client == nil {
		return nil, ErrNilClient
	}

	transportAddress, err := transportAddressFromURLString(transportURL)
	if err != nil {
		return nil, &InvalidTransportURLError{URL: transportURL}
	}

	rc.transportAddress = transportAddress

	dialer := &net.Dialer{
		Timeout:   httpClientTimeout,
		KeepAlive: httpClientKeepalive,
	}

	transport, ok := rc.client.Transport.(*http.Transport)
	if !ok {
		return nil, &WrongTransportError{Got: rc.client.Transport}
	}

	tr := transport.Clone()

	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		conn, err := dialer.DialContext(ctx, network, transportAddress)
		if err != nil {
			return nil, err
		}

		return conn, nil
	}

	rc.client = &http.Client{
		Transport:     tr,
		CheckRedirect: rc.client.CheckRedirect,
		Timeout:       rc.client.Timeout,
	}

	return rc, nil
}

// SetProxyProtocolV2 enables or disables PROXY protocol v2 support.
func (rc *RequestHTTPClient) SetProxyProtocolV2(enable bool) *RequestHTTPClient {
	rc.enableProxyProtoV2 = enable

	return rc
}

// SetProxyProtocolHeader sets a custom PROXY protocol header for the client's dialer.
func (rc *RequestHTTPClient) SetProxyProtocolHeader(header proxyproto.Header) (*RequestHTTPClient, error) {
	if rc.transportAddress == emptyString {
		return nil, ErrTransportOverrideRequired
	}

	if rc.client == nil {
		return nil, ErrNilClient
	}

	dialer := &net.Dialer{
		Timeout:   httpClientTimeout,
		KeepAlive: httpClientKeepalive,
	}

	transport, ok := rc.client.Transport.(*http.Transport)
	if !ok {
		return nil, &WrongTransportError{Got: rc.client.Transport}
	}

	tr := transport.Clone()

	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		conn, err := dialer.DialContext(ctx, network, rc.transportAddress)
		if err != nil {
			return nil, err
		}

		if _, err = header.WriteTo(conn); err != nil {
			conn.Close()

			return nil, fmt.Errorf("failed to write PROXY header: %w", err)
		}

		return conn, nil
	}

	rc.client = &http.Client{
		Transport:     tr,
		CheckRedirect: rc.client.CheckRedirect,
		Timeout:       rc.client.Timeout,
	}

	return rc, nil
}

// SetClientTimeout sets the timeout for the HTTP client in seconds.
func (rc *RequestHTTPClient) SetClientTimeout(timeout int) (*RequestHTTPClient, error) {
	if rc.client == nil {
		return nil, ErrNilClient
	}

	if timeout < 0 {
		return nil, &InvalidTimeoutError{Value: timeout}
	}

	t := time.Duration(timeout) * time.Second
	rc.client.Timeout = t

	return rc, nil
}

// SetFollowRedirects configures whether the HTTP client follows redirects.
func (rc *RequestHTTPClient) SetFollowRedirects(follow bool) *RequestHTTPClient {
	if rc == nil || rc.client == nil {
		return rc
	}

	if follow {
		rc.client.CheckRedirect = nil
	} else {
		rc.client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}

	return rc
}

// NewHTTPClientFromRequestConfig initializes a RequestHTTPClient using the provided RequestConfig.
func NewHTTPClientFromRequestConfig(
	r RequestConfig,
	serverName string,
	caPool *x509.CertPool,
) (*RequestHTTPClient, error) {
	reqClient := NewRequestHTTPClient()
	reqClient.SetFollowRedirects(r.FollowRedirects)

	_, err := reqClient.SetCACertsPool(caPool)
	if err != nil {
		return nil, fmt.Errorf("SetCACertsPool error: %w", err)
	}

	_, err = reqClient.SetInsecureSkipVerify(r.Insecure)
	if err != nil {
		return nil, fmt.Errorf("SetInsecureSkipVerify error: %w", err)
	}

	_, err = reqClient.SetClientTimeout(r.ClientTimeout)
	if err != nil {
		return nil, fmt.Errorf("SetClientTimeout error: %w", err)
	}

	_, err = reqClient.SetMethod(r.RequestMethod)
	if err != nil {
		return nil, fmt.Errorf("SetMethod error: %w", err)
	}

	_, err = reqClient.SetServerName(serverName)
	if err != nil {
		return nil, fmt.Errorf("SetServerName error: %w", err)
	}

	_, err = reqClient.SetTransportOverride(r.TransportOverrideURL)
	if err != nil {
		return nil, fmt.Errorf("SetTransportOverride error: %w", err)
	}

	reqClient.SetProxyProtocolV2(r.EnableProxyProtocolV2)

	if r.EnableProxyProtocolV2 && r.TransportOverrideURL == emptyString {
		return nil, ErrProxyProtoNeedsOverride
	}

	if r.EnableProxyProtocolV2 && reqClient.transportAddress != emptyString {
		header, err := proxyProtoHeaderFromRequest(r, serverName)
		if err != nil {
			return nil, fmt.Errorf("error creating proxyproto Header: %w", err)
		}

		_, err = reqClient.SetProxyProtocolHeader(header)
		if err != nil {
			return nil, fmt.Errorf("SetProxyProtocolHeader error: %w", err)
		}
	}

	return reqClient, nil
}

// processHTTPRequestsByHost executes the configured HTTP requests for all hosts and URIs.
//
//nolint:revive
func processHTTPRequestsByHost(
	ctx context.Context,
	w io.Writer,
	r RequestConfig,
	caPool *x509.CertPool,
	isVerbose bool,
	limiter ...*requestLimiter,
) ([]ResponseData, error) {
	var lim *requestLimiter
	if len(limiter) > 0 {
		lim = limiter[0]
	}

	if lim == nil || len(r.Hosts) <= 1 {
		return processHostsSequentially(ctx, w, r, caPool, isVerbose, lim)
	}

	return processHostsConcurrently(ctx, w, r, caPool, isVerbose, lim)
}

//nolint:revive
func processHostsSequentially(
	ctx context.Context,
	w io.Writer,
	r RequestConfig,
	caPool *x509.CertPool,
	isVerbose bool,
	limiter *requestLimiter,
) ([]ResponseData, error) {
	var responseDataList []ResponseData

	for _, host := range r.Hosts {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		hostResults, err := processRequestsForHost(ctx, w, r, host, caPool, isVerbose, limiter)
		if err != nil {
			return nil, err
		}

		responseDataList = append(responseDataList, hostResults...)
	}

	return responseDataList, nil
}

//nolint:revive
func processHostsConcurrently(
	ctx context.Context,
	w io.Writer,
	r RequestConfig,
	caPool *x509.CertPool,
	isVerbose bool,
	limiter *requestLimiter,
) ([]ResponseData, error) {
	hostResultsList := make([][]ResponseData, len(r.Hosts))

	g, gCtx := errgroup.WithContext(ctx)
	if limiter != nil && limiter.limit() > 0 {
		g.SetLimit(limiter.limit())
	}

	for i, host := range r.Hosts {
		if err := gCtx.Err(); err != nil {
			break
		}

		g.Go(func() error {
			results, err := processRequestsForHost(gCtx, w, r, host, caPool, isVerbose, limiter)
			if err != nil {
				return err
			}

			hostResultsList[i] = results

			return nil
		})
	}

	if err := g.Wait(); err != nil {
		return nil, err
	}

	var responseDataList []ResponseData
	for _, res := range hostResultsList {
		responseDataList = append(responseDataList, res...)
	}

	return responseDataList, nil
}

// processRequestsForHost initializes the HTTP client and executes all configured URIs for a single host.
//
//nolint:revive
func processRequestsForHost(
	ctx context.Context,
	w io.Writer,
	r RequestConfig,
	host Host,
	caPool *x509.CertPool,
	isVerbose bool,
	limiter *requestLimiter,
) ([]ResponseData, error) {
	reqClient, err := NewHTTPClientFromRequestConfig(r, host.Name, caPool)
	if err != nil {
		return nil, err
	}

	urlList, err := getUrlsFromHost(host)
	if err != nil {
		return nil, err
	}

	if limiter == nil || len(urlList) <= 1 {
		return processURIsSequentially(ctx, w, r, reqClient, urlList, isVerbose, limiter)
	}

	return processURIsConcurrently(ctx, w, r, reqClient, urlList, isVerbose, limiter)
}

//nolint:revive
func processURIsSequentially(
	ctx context.Context,
	w io.Writer,
	r RequestConfig,
	reqClient *RequestHTTPClient,
	urlList []string,
	isVerbose bool,
	limiter *requestLimiter,
) ([]ResponseData, error) {
	requestBodyBytes := []byte(r.RequestBody)
	responseDataList := make([]ResponseData, len(urlList))

	for i, reqURL := range urlList {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if err := limiter.acquire(ctx); err != nil {
			return nil, err
		}

		responseDataList[i] = executeSingleRequestWithLimiterOutput(
			ctx, w, r, reqClient, reqURL, requestBodyBytes, isVerbose, limiter,
		)
		limiter.release()
	}

	return responseDataList, nil
}

//nolint:revive
func processURIsConcurrently(
	ctx context.Context,
	w io.Writer,
	r RequestConfig,
	reqClient *RequestHTTPClient,
	urlList []string,
	isVerbose bool,
	limiter *requestLimiter,
) ([]ResponseData, error) {
	requestBodyBytes := []byte(r.RequestBody)
	responseDataList := make([]ResponseData, len(urlList))

	g, gCtx := errgroup.WithContext(ctx)

	for i, reqURL := range urlList {
		if err := limiter.acquire(gCtx); err != nil {
			_ = g.Wait()

			return nil, err
		}

		g.Go(func() error {
			defer limiter.release()

			responseDataList[i] = executeSingleRequestWithLimiterOutput(
				gCtx, w, r, reqClient, reqURL, requestBodyBytes, isVerbose, limiter,
			)

			return nil
		})
	}

	if err := g.Wait(); err != nil {
		return nil, err
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	return responseDataList, nil
}

//nolint:revive
func executeSingleRequestWithLimiterOutput(
	ctx context.Context,
	w io.Writer,
	r RequestConfig,
	reqClient *RequestHTTPClient,
	reqURL string,
	requestBodyBytes []byte,
	isVerbose bool,
	limiter *requestLimiter,
) ResponseData {
	if w == nil {
		w = io.Discard
	}

	if limiter != nil && w != io.Discard {
		var buf bytes.Buffer

		resp := executeSingleRequest(ctx, &buf, r, reqClient, reqURL, requestBodyBytes, isVerbose)
		if buf.Len() > 0 {
			limiter.writeOutput(w, buf.Bytes())
		}

		return resp
	}

	return executeSingleRequest(ctx, w, r, reqClient, reqURL, requestBodyBytes, isVerbose)
}

// executeSingleRequest performs a single HTTP request and returns the collected response data.
func executeSingleRequest(
	ctx context.Context,
	w io.Writer,
	r RequestConfig,
	reqClient *RequestHTTPClient,
	reqURL string,
	requestBodyBytes []byte,
	isVerbose bool,
) ResponseData {
	responseData := ResponseData{
		Request:          r,
		TransportAddress: reqClient.transportAddress,
		URL:              reqURL,
	}

	requestBodyReader := bytes.NewReader(requestBodyBytes)

	req, err := http.NewRequestWithContext(ctx, reqClient.method, reqURL, requestBodyReader)
	if err != nil {
		responseData.Error = fmt.Errorf("failed to create request: %w", err)
		return responseData
	}

	ua := httpUserAgent
	if len(r.UserAgent) > 0 {
		ua = r.UserAgent
	}

	for _, header := range r.RequestHeaders {
		req.Header.Add(header.Key, header.Value)
	}

	req.Header.Set("User-Agent", ua)

	if err := r.PrintRequestDebug(w, req); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: PrintRequestDebug failed: %v\n", err)
	}

	start := time.Now()

	resp, err := reqClient.client.Do(req)
	if err != nil {
		responseData.Duration = time.Since(start)
		responseData.Error = err

		return responseData
	}

	r.PrintResponseDebug(w, resp)

	responseData.Response = resp

	responseData.ImportResponseBody()
	responseData.EvaluateResponseHeaders()

	responseData.Duration = time.Since(start)

	if err := resp.Body.Close(); err != nil {
		fmt.Printf("unable to close response Body: %v\n", err)
	}

	return responseData
}
