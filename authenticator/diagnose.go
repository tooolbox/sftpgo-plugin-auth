// Copyright (C) 2023 Nicola Murino
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, version 3.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

package authenticator

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/sftpgo/sdk"
)

// DiagnoseOptions configures a Run() invocation. Most fields mirror the serve
// command's flags 1:1; TestUser/TestPassword drive the per-user binding step;
// Writer is where human-readable output goes.
type DiagnoseOptions struct {
	Configs       []Config
	TestUser      string
	TestPassword  string
	Writer        io.Writer
	JSON          bool
	EventLogHost  string // empty disables event-log enrichment
	EventLogQuery bool
}

// StepStatus is the outcome of one diagnostic step.
type StepStatus string

const (
	StatusOK      StepStatus = "OK"
	StatusFail    StepStatus = "FAIL"
	StatusSkip    StepStatus = "skipped"
	StatusWarn    StepStatus = "WARN"
	StatusInfo    StepStatus = "INFO"
)

// StepResult is one line in the diagnose output.
type StepResult struct {
	Name     string        `json:"name"`
	Status   StepStatus    `json:"status"`
	Detail   string        `json:"detail,omitempty"`
	Hint     string        `json:"hint,omitempty"`
	Duration time.Duration `json:"duration_ms,omitempty"`
	Error    string        `json:"error,omitempty"`
	// Structured extras. These are exposed via the JSON output so external
	// tooling can read them; the human renderer formats Detail/Hint instead.
	Extras map[string]any `json:"extras,omitempty"`
}

// BackendReport collects the results for a single LDAP backend (i.e. one
// authenticator.Config).
type BackendReport struct {
	Index   int           `json:"index"`
	URL     string        `json:"url"`
	BaseDN  string        `json:"base_dn"`
	Steps   []StepResult  `json:"steps"`
	Failed  bool          `json:"failed"`
	Elapsed time.Duration `json:"elapsed_ms"`
}

// Report is the top-level diagnose result.
type Report struct {
	Backends []BackendReport `json:"backends"`
	Failed   bool            `json:"failed"`
}

// Run executes the diagnose flow against all configured backends and writes a
// report to opts.Writer. The returned Report captures the same data
// structurally for JSON/programmatic use.
func Run(ctx context.Context, opts DiagnoseOptions) (*Report, error) {
	if opts.Writer == nil {
		opts.Writer = io.Discard
	}
	if len(opts.Configs) == 0 {
		return nil, errors.New("no configurations to diagnose")
	}

	report := &Report{}
	for cfgIdx, cfg := range opts.Configs {
		// One backend can have multiple URLs. We diagnose each URL separately
		// because failure modes are URL-specific.
		urls := dedupeURLs(cfg.DialURLs)
		if len(urls) == 0 {
			urls = []string{""}
		}
		for _, dialURL := range urls {
			r := diagnoseBackend(ctx, cfgIdx, dialURL, &cfg, opts)
			if r.Failed {
				report.Failed = true
			}
			report.Backends = append(report.Backends, r)
		}
	}

	if opts.JSON {
		enc := json.NewEncoder(opts.Writer)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
	} else {
		renderHuman(opts.Writer, report)
	}
	return report, nil
}

func dedupeURLs(in []string) []string {
	var out []string
	for _, u := range in {
		if u == "" {
			continue
		}
		if !contains(out, u) {
			out = append(out, u)
		}
	}
	return out
}

func diagnoseBackend(ctx context.Context, idx int, dialURL string, cfg *Config, opts DiagnoseOptions) BackendReport {
	start := time.Now()
	br := BackendReport{
		Index:  idx + 1,
		URL:    dialURL,
		BaseDN: cfg.BaseDN,
	}
	defer func() {
		br.Elapsed = time.Since(start)
	}()

	// Step: validate config
	tmpAuth := &LDAPAuthenticator{
		DialURLs:               []string{dialURL},
		BaseDN:                 cfg.BaseDN,
		Username:               cfg.Username,
		Password:               cfg.Password,
		StartTLS:               cfg.StartTLS,
		SearchQuery:            cfg.SearchQuery,
		GroupAttributes:        cfg.GroupAttributes,
		PrimaryGroupPrefix:     strings.ToLower(cfg.PrimaryGroupPrefix),
		SecondaryGroupPrefix:   strings.ToLower(cfg.SecondaryGroupPrefix),
		MembershipGroupPrefix:  strings.ToLower(cfg.MembershipGroupPrefix),
		RequireGroups:          cfg.RequireGroups,
		SFTPGoUserRequirements: cfg.SFTPGoUserRequirements,
		BaseDir:                cfg.BaseDir,
	}
	br.Steps = append(br.Steps, runStep("validate config", func() (string, string, map[string]any, error) {
		if err := tmpAuth.validate(); err != nil {
			return "", "", nil, err
		}
		return fmt.Sprintf("base=%q url=%q starttls=%d", cfg.BaseDN, dialURL, cfg.StartTLS), "", nil, nil
	}))
	if br.Steps[len(br.Steps)-1].Status == StatusFail {
		br.Failed = true
		return br
	}

	// Step: TLS config (load CAs)
	rootCAs, err := loadCACerts(cfg.CACertificates)
	tlsConfig := &tls.Config{
		RootCAs:            rootCAs,
		InsecureSkipVerify: cfg.SkipTLSVerify,
	}
	br.Steps = append(br.Steps, stepFromErr("build tls config",
		fmt.Sprintf("ca_certs=%d skip_verify=%t system_pool=%t", len(cfg.CACertificates), cfg.SkipTLSVerify, rootCAs == nil),
		err))
	if err != nil {
		br.Failed = true
		return br
	}
	tmpAuth.tlsConfig = tlsConfig

	// Step: parse URL + DNS resolve + TCP connect
	host, port, scheme, urlErr := parseLDAPURL(dialURL)
	br.Steps = append(br.Steps, stepFromErr("parse ldap url",
		fmt.Sprintf("scheme=%s host=%s port=%s", scheme, host, port), urlErr))
	if urlErr != nil {
		br.Failed = true
		return br
	}

	addrs, dnsDur, dnsErr := resolveHost(ctx, host)
	if dnsErr != nil {
		br.Steps = append(br.Steps, StepResult{
			Name:     "dns resolve",
			Status:   StatusFail,
			Detail:   host,
			Error:    dnsErr.Error(),
			Hint:     "verify the hostname is resolvable from this machine; try 'nslookup " + host + "' or 'Resolve-DnsName " + host + "'",
			Duration: dnsDur,
		})
		br.Failed = true
		return br
	}
	br.Steps = append(br.Steps, StepResult{
		Name:     "dns resolve",
		Status:   StatusOK,
		Detail:   fmt.Sprintf("%s -> %s", host, strings.Join(addrs, ", ")),
		Duration: dnsDur,
		Extras:   map[string]any{"addrs": addrs},
	})

	tcpDur, tcpErr := tcpProbe(ctx, addrs[0], port)
	if tcpErr != nil {
		hint := "TCP connect failed; check firewall and that the LDAP service is listening"
		if scheme == "ldaps" {
			hint += " on " + port + " (LDAPS)"
		}
		br.Steps = append(br.Steps, StepResult{
			Name:     "tcp connect",
			Status:   StatusFail,
			Detail:   fmt.Sprintf("%s:%s", addrs[0], port),
			Error:    tcpErr.Error(),
			Hint:     hint,
			Duration: tcpDur,
		})
		br.Failed = true
		return br
	}
	br.Steps = append(br.Steps, StepResult{
		Name:     "tcp connect",
		Status:   StatusOK,
		Detail:   fmt.Sprintf("%s:%s", addrs[0], port),
		Duration: tcpDur,
	})

	// Step: TLS handshake (only if scheme is ldaps; STARTTLS is a separate step)
	if scheme == "ldaps" {
		chainStep := tlsHandshakeStep(ctx, addrs[0], port, host, tlsConfig)
		br.Steps = append(br.Steps, chainStep)
		if chainStep.Status == StatusFail {
			br.Failed = true
			return br
		}
	}

	// Step: ldap.DialURL
	dialStart := time.Now()
	conn, dialErr := ldap.DialURL(dialURL,
		ldap.DialWithDialer(&net.Dialer{Timeout: 15 * time.Second}),
		ldap.DialWithTLSConfig(tlsConfig),
	)
	dialDur := time.Since(dialStart)
	if dialErr != nil {
		wrapped := Classify(OpDial, ConnCtx{URL: dialURL}, dialErr)
		br.Steps = append(br.Steps, StepResult{
			Name:     "ldap dial",
			Status:   StatusFail,
			Detail:   dialURL,
			Error:    wrapped.Error(),
			Hint:     hintOf(wrapped),
			Duration: dialDur,
		})
		br.Failed = true
		return br
	}
	defer conn.Close() //nolint:errcheck
	conn.SetTimeout(15 * time.Second)
	br.Steps = append(br.Steps, StepResult{
		Name:     "ldap dial",
		Status:   StatusOK,
		Detail:   dialURL,
		Duration: dialDur,
	})

	// Step: STARTTLS (if requested)
	if cfg.StartTLS == 1 {
		stStart := time.Now()
		stErr := conn.StartTLS(tlsConfig)
		stDur := time.Since(stStart)
		if stErr != nil {
			wrapped := Classify(OpStartTLS, ConnCtx{URL: dialURL}, stErr)
			br.Steps = append(br.Steps, StepResult{
				Name:     "starttls",
				Status:   StatusFail,
				Error:    wrapped.Error(),
				Hint:     hintOf(wrapped),
				Duration: stDur,
			})
			br.Failed = true
			return br
		}
		br.Steps = append(br.Steps, StepResult{Name: "starttls", Status: StatusOK, Duration: stDur})
	} else if scheme == "ldap" {
		br.Steps = append(br.Steps, StepResult{
			Name:   "starttls",
			Status: StatusSkip,
			Detail: "starttls=0 and scheme is ldap (plaintext)",
			Hint:   "AD requires encryption for password operations; consider STARTTLS=1 or ldaps://",
		})
	}

	// Step: service bind
	bindStart := time.Now()
	var bindErr error
	if cfg.Password == "" {
		bindErr = conn.UnauthenticatedBind(cfg.Username)
	} else {
		bindErr = conn.Bind(cfg.Username, cfg.Password)
	}
	bindDur := time.Since(bindStart)
	if bindErr != nil {
		wrapped := Classify(OpBindSvc, ConnCtx{URL: dialURL, Username: cfg.Username, BaseDN: cfg.BaseDN}, bindErr)
		br.Steps = append(br.Steps, StepResult{
			Name:     "service bind",
			Status:   StatusFail,
			Detail:   fmt.Sprintf("bind_dn=%s anonymous=%t", cfg.Username, cfg.Password == ""),
			Error:    wrapped.Error(),
			Hint:     hintOf(wrapped),
			Duration: bindDur,
			Extras:   extrasFromOpError(wrapped),
		})
		br.Failed = true
		return br
	}
	br.Steps = append(br.Steps, StepResult{
		Name:     "service bind",
		Status:   StatusOK,
		Detail:   fmt.Sprintf("bind_dn=%s anonymous=%t", cfg.Username, cfg.Password == ""),
		Duration: bindDur,
	})

	// Step: RootDSE attributes (informational; very useful for AD topology)
	rootDSEStep := readRootDSE(conn)
	br.Steps = append(br.Steps, rootDSEStep)

	// Step: search for the test user (only if provided)
	if opts.TestUser == "" {
		br.Steps = append(br.Steps, StepResult{
			Name:   "search test user",
			Status: StatusSkip,
			Detail: "--test-user not provided",
		})
		return br
	}

	filter := strings.ReplaceAll(cfg.SearchQuery, "%username%", ldap.EscapeFilter(opts.TestUser))
	attributes := append([]string{"dn"}, cfg.GroupAttributes...)
	searchReq := ldap.NewSearchRequest(cfg.BaseDN,
		ldap.ScopeWholeSubtree, ldap.DerefInSearching, 0, 0, false,
		filter, attributes, nil)
	searchStart := time.Now()
	sr, searchErr := conn.Search(searchReq)
	searchDur := time.Since(searchStart)
	if searchErr != nil {
		wrapped := Classify(OpSearch, ConnCtx{URL: dialURL, BaseDN: cfg.BaseDN, Filter: filter, Username: opts.TestUser}, searchErr)
		br.Steps = append(br.Steps, StepResult{
			Name:     "search test user",
			Status:   StatusFail,
			Detail:   fmt.Sprintf("filter=%s base=%s scope=sub", filter, cfg.BaseDN),
			Error:    wrapped.Error(),
			Hint:     hintOf(wrapped),
			Duration: searchDur,
			Extras:   extrasFromOpError(wrapped),
		})
		br.Failed = true
		return br
	}
	if len(sr.Entries) != 1 {
		hint := "no match — verify ldap-search-query and that ldap-base-dn covers the user"
		if len(sr.Entries) > 1 {
			hint = fmt.Sprintf("filter matched %d entries; tighten ldap-search-query so it returns exactly one", len(sr.Entries))
		}
		br.Steps = append(br.Steps, StepResult{
			Name:     "search test user",
			Status:   StatusFail,
			Detail:   fmt.Sprintf("filter=%s base=%s entries=%d", filter, cfg.BaseDN, len(sr.Entries)),
			Error:    fmt.Sprintf("expected 1 entry, got %d", len(sr.Entries)),
			Hint:     hint,
			Duration: searchDur,
			Extras:   map[string]any{"entries": len(sr.Entries), "filter": filter},
		})
		br.Failed = true
		return br
	}
	entry := sr.Entries[0]
	groupCounts := map[string]int{}
	for _, attr := range entry.Attributes {
		groupCounts[attr.Name] = len(attr.Values)
	}
	br.Steps = append(br.Steps, StepResult{
		Name:     "search test user",
		Status:   StatusOK,
		Detail:   fmt.Sprintf("dn=%s attrs=%v", entry.DN, groupCounts),
		Duration: searchDur,
		Extras: map[string]any{
			"dn":        entry.DN,
			"filter":    filter,
			"attrs":     groupCounts,
			"raw_attrs": flattenAttrs(entry.Attributes),
		},
	})

	// Step: group preview
	br.Steps = append(br.Steps, previewGroups(tmpAuth, entry))

	// Step: bind as user
	if opts.TestPassword == "" {
		br.Steps = append(br.Steps, StepResult{
			Name:   "bind as test user",
			Status: StatusSkip,
			Detail: "--test-password not provided",
		})
		return br
	}
	userBindStart := time.Now()
	userBindErr := conn.Bind(entry.DN, opts.TestPassword)
	userBindDur := time.Since(userBindStart)
	if userBindErr != nil {
		wrapped := Classify(OpBindUser, ConnCtx{URL: dialURL, Username: entry.DN, BaseDN: cfg.BaseDN}, userBindErr)
		extras := extrasFromOpError(wrapped)
		// Best-effort event log enrichment for AD locked / failed-logon cases.
		if opts.EventLogQuery {
			if events, evErr := queryEventLog(opts.EventLogHost, opts.TestUser, 5*time.Minute); evErr == nil && len(events) > 0 {
				extras["event_log"] = events
			} else if evErr != nil {
				extras["event_log_error"] = evErr.Error()
			}
		}
		br.Steps = append(br.Steps, StepResult{
			Name:     "bind as test user",
			Status:   StatusFail,
			Detail:   fmt.Sprintf("dn=%s", entry.DN),
			Error:    wrapped.Error(),
			Hint:     hintOf(wrapped),
			Duration: userBindDur,
			Extras:   extras,
		})
		br.Failed = true
		return br
	}
	br.Steps = append(br.Steps, StepResult{
		Name:     "bind as test user",
		Status:   StatusOK,
		Detail:   fmt.Sprintf("dn=%s", entry.DN),
		Duration: userBindDur,
	})

	// Step: simulate getUser (the SFTPGo-facing payload)
	br.Steps = append(br.Steps, simulateGetUser(tmpAuth, entry, opts.TestUser))

	return br
}

// runStep runs fn and returns a StepResult; fn returns (detail, hint, extras, err).
func runStep(name string, fn func() (string, string, map[string]any, error)) StepResult {
	start := time.Now()
	detail, hint, extras, err := fn()
	d := time.Since(start)
	if err != nil {
		return StepResult{Name: name, Status: StatusFail, Detail: detail, Error: err.Error(), Hint: hint, Duration: d, Extras: extras}
	}
	return StepResult{Name: name, Status: StatusOK, Detail: detail, Hint: hint, Duration: d, Extras: extras}
}

func stepFromErr(name, detail string, err error) StepResult {
	if err == nil {
		return StepResult{Name: name, Status: StatusOK, Detail: detail}
	}
	return StepResult{Name: name, Status: StatusFail, Detail: detail, Error: err.Error()}
}

func parseLDAPURL(raw string) (host, port, scheme string, err error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", "", "", err
	}
	scheme = strings.ToLower(u.Scheme)
	if scheme != "ldap" && scheme != "ldaps" {
		return "", "", "", fmt.Errorf("unsupported scheme %q (expected ldap or ldaps)", u.Scheme)
	}
	host = u.Hostname()
	port = u.Port()
	if port == "" {
		if scheme == "ldaps" {
			port = "636"
		} else {
			port = "389"
		}
	}
	return host, port, scheme, nil
}

func resolveHost(ctx context.Context, host string) ([]string, time.Duration, error) {
	start := time.Now()
	if ip := net.ParseIP(host); ip != nil {
		return []string{ip.String()}, time.Since(start), nil
	}
	dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupHost(dctx, host)
	return addrs, time.Since(start), err
}

func tcpProbe(ctx context.Context, addr, port string) (time.Duration, error) {
	start := time.Now()
	d := net.Dialer{Timeout: 5 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(addr, port))
	dur := time.Since(start)
	if err != nil {
		return dur, err
	}
	_ = conn.Close()
	return dur, nil
}

// tlsHandshakeStep does a raw TLS dial so we can capture the cert chain even
// on verify failure (with InsecureSkipVerify). Then it re-dials with verify
// enabled (matching tlsConfig) to determine whether verification would
// succeed. Both outcomes are reported.
func tlsHandshakeStep(ctx context.Context, addr, port, sni string, tlsConfig *tls.Config) StepResult {
	start := time.Now()
	rawCfg := &tls.Config{InsecureSkipVerify: true, ServerName: sni}
	d := net.Dialer{Timeout: 10 * time.Second}
	rawConn, err := tls.DialWithDialer(&d, "tcp", net.JoinHostPort(addr, port), rawCfg)
	dur := time.Since(start)
	if err != nil {
		return StepResult{
			Name:     "tls handshake (raw)",
			Status:   StatusFail,
			Detail:   fmt.Sprintf("%s:%s sni=%s", addr, port, sni),
			Error:    err.Error(),
			Hint:     "TLS handshake failed even with verification disabled; the port may not be speaking TLS, or the server only supports a TLS version this client rejects",
			Duration: dur,
		}
	}
	state := rawConn.ConnectionState()
	_ = rawConn.Close()
	chain := summarizeChain(state.PeerCertificates)

	// Now try with the configured verification.
	verifyStart := time.Now()
	verifyCfg := tlsConfig.Clone()
	verifyCfg.ServerName = sni
	verifyConn, verifyErr := tls.DialWithDialer(&d, "tcp", net.JoinHostPort(addr, port), verifyCfg)
	verifyDur := time.Since(verifyStart)
	if verifyConn != nil {
		_ = verifyConn.Close()
	}

	res := StepResult{
		Name:     "tls handshake",
		Detail:   fmt.Sprintf("%s:%s sni=%s tls=%s cipher=%s", addr, port, sni, tlsVersion(state.Version), tls.CipherSuiteName(state.CipherSuite)),
		Duration: dur + verifyDur,
		Extras: map[string]any{
			"tls_version": tlsVersion(state.Version),
			"cipher":      tls.CipherSuiteName(state.CipherSuite),
			"chain":       chain,
		},
	}
	if verifyErr != nil {
		res.Status = StatusFail
		res.Error = verifyErr.Error()
		res.Hint = "the server presented a certificate, but verification failed; chain detail follows. Add the issuing CA via --ca-certificates, or use --skip-tls-verify=1 only for testing.\n" + chainTextLines(chain)
		return res
	}
	res.Status = StatusOK
	res.Detail += "\n" + chainTextLines(chain)
	return res
}

type certInfo struct {
	Subject      string    `json:"subject"`
	Issuer       string    `json:"issuer"`
	Serial       string    `json:"serial"`
	NotBefore    time.Time `json:"not_before"`
	NotAfter     time.Time `json:"not_after"`
	DNSNames     []string  `json:"dns_names,omitempty"`
	IPAddresses  []string  `json:"ip_addresses,omitempty"`
	IsCA         bool      `json:"is_ca"`
}

func summarizeChain(certs []*x509.Certificate) []certInfo {
	out := make([]certInfo, 0, len(certs))
	for _, c := range certs {
		ips := make([]string, 0, len(c.IPAddresses))
		for _, ip := range c.IPAddresses {
			ips = append(ips, ip.String())
		}
		out = append(out, certInfo{
			Subject:     c.Subject.String(),
			Issuer:      c.Issuer.String(),
			Serial:      c.SerialNumber.String(),
			NotBefore:   c.NotBefore,
			NotAfter:    c.NotAfter,
			DNSNames:    c.DNSNames,
			IPAddresses: ips,
			IsCA:        c.IsCA,
		})
	}
	return out
}

func chainTextLines(chain []certInfo) string {
	var sb strings.Builder
	for i, c := range chain {
		fmt.Fprintf(&sb, "  cert[%d]: subject=%s\n", i, c.Subject)
		fmt.Fprintf(&sb, "           issuer=%s\n", c.Issuer)
		fmt.Fprintf(&sb, "           validity=%s .. %s\n", c.NotBefore.Format(time.RFC3339), c.NotAfter.Format(time.RFC3339))
		if len(c.DNSNames) > 0 {
			fmt.Fprintf(&sb, "           dns=%s\n", strings.Join(c.DNSNames, ", "))
		}
		if len(c.IPAddresses) > 0 {
			fmt.Fprintf(&sb, "           ips=%s\n", strings.Join(c.IPAddresses, ", "))
		}
	}
	return strings.TrimRight(sb.String(), "\n")
}

func tlsVersion(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS1.0"
	case tls.VersionTLS11:
		return "TLS1.1"
	case tls.VersionTLS12:
		return "TLS1.2"
	case tls.VersionTLS13:
		return "TLS1.3"
	}
	return fmt.Sprintf("0x%04x", v)
}

func readRootDSE(conn *ldap.Conn) StepResult {
	start := time.Now()
	req := ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 0, false,
		"(objectClass=*)",
		[]string{"defaultNamingContext", "rootDomainNamingContext", "configurationNamingContext", "schemaNamingContext",
			"dnsHostName", "supportedLDAPVersion", "supportedSASLMechanisms", "supportedControl", "vendorName", "vendorVersion"},
		nil)
	sr, err := conn.Search(req)
	d := time.Since(start)
	if err != nil {
		return StepResult{
			Name:     "rootDSE",
			Status:   StatusWarn,
			Error:    err.Error(),
			Hint:     "rootDSE read is informational; failure is not fatal but may indicate ACL issues",
			Duration: d,
		}
	}
	extras := map[string]any{}
	var details []string
	if len(sr.Entries) > 0 {
		for _, attr := range sr.Entries[0].Attributes {
			extras[attr.Name] = attr.Values
			details = append(details, fmt.Sprintf("%s=%s", attr.Name, strings.Join(attr.Values, "|")))
		}
	}
	return StepResult{
		Name:     "rootDSE",
		Status:   StatusInfo,
		Detail:   strings.Join(details, "\n  "),
		Duration: d,
		Extras:   extras,
	}
}

func previewGroups(a *LDAPAuthenticator, entry *ldap.Entry) StepResult {
	var primary, secondary, membership []string
	for _, attr := range entry.Attributes {
		if !contains(a.GroupAttributes, attr.Name) {
			continue
		}
		for _, v := range attr.Values {
			cn := getCNFromDN(v)
			if cn == "" {
				continue
			}
			switch {
			case a.PrimaryGroupPrefix != "" && strings.HasPrefix(cn, a.PrimaryGroupPrefix):
				primary = append(primary, cn)
			case a.SecondaryGroupPrefix != "" && strings.HasPrefix(cn, a.SecondaryGroupPrefix):
				secondary = append(secondary, cn)
			case a.MembershipGroupPrefix != "" && strings.HasPrefix(cn, a.MembershipGroupPrefix):
				membership = append(membership, cn)
			}
		}
	}
	status := StatusOK
	hint := ""
	if a.RequireGroups && len(primary)+len(secondary)+len(membership) == 0 {
		status = StatusWarn
		hint = "RequireGroups is on but no groups matched any prefix; auth would be rejected at the group-membership step"
	}
	return StepResult{
		Name:   "group prefix preview",
		Status: status,
		Detail: fmt.Sprintf("primary(%s)=%v secondary(%s)=%v membership(%s)=%v",
			a.PrimaryGroupPrefix, primary,
			a.SecondaryGroupPrefix, secondary,
			a.MembershipGroupPrefix, membership),
		Hint: hint,
		Extras: map[string]any{
			"primary":    primary,
			"secondary":  secondary,
			"membership": membership,
		},
	}
}

func simulateGetUser(a *LDAPAuthenticator, entry *ldap.Entry, username string) StepResult {
	stub := sdk.User{BaseUser: sdk.BaseUser{Username: username}}
	stubJSON, _ := json.Marshal(stub)
	out, err := a.getUser(stubJSON, entry.Attributes)
	if err != nil {
		return StepResult{
			Name:   "simulate sftpgo user payload",
			Status: StatusFail,
			Error:  err.Error(),
			Hint:   "this is the same code path SFTPGo would hit after authentication; fix this and the live flow will work",
		}
	}
	if out == nil {
		return StepResult{
			Name:   "simulate sftpgo user payload",
			Status: StatusInfo,
			Detail: "no user payload returned (would mean: existing SFTPGo user is up-to-date and requires no changes)",
		}
	}
	// Pretty-print the JSON so it's readable.
	var pretty map[string]any
	_ = json.Unmarshal(out, &pretty)
	prettyBytes, _ := json.MarshalIndent(pretty, "  ", "  ")
	return StepResult{
		Name:   "simulate sftpgo user payload",
		Status: StatusOK,
		Detail: string(prettyBytes),
		Extras: map[string]any{"payload_bytes": len(out)},
	}
}

func flattenAttrs(attrs []*ldap.EntryAttribute) map[string][]string {
	out := make(map[string][]string, len(attrs))
	for _, a := range attrs {
		out[a.Name] = a.Values
	}
	return out
}

func hintOf(err error) string {
	var opErr *LDAPOpError
	if errors.As(err, &opErr) {
		return opErr.Hint
	}
	return ""
}

func extrasFromOpError(err error) map[string]any {
	out := map[string]any{}
	var opErr *LDAPOpError
	if errors.As(err, &opErr) {
		if opErr.LDAPCode != 0 {
			out["ldap_code"] = opErr.LDAPCode
			out["ldap_code_name"] = opErr.LDAPCodeStr
		}
		if opErr.ADSubCode != "" {
			out["ad_sub_code"] = opErr.ADSubCode
			out["ad_reason"] = opErr.ADReason
		}
		if opErr.URL != "" {
			out["url"] = opErr.URL
		}
		if opErr.Filter != "" {
			out["filter"] = opErr.Filter
		}
		if opErr.BaseDN != "" {
			out["base_dn"] = opErr.BaseDN
		}
		if opErr.Username != "" {
			out["username"] = opErr.Username
		}
		out["op"] = string(opErr.Op)
	}
	return out
}

func renderHuman(w io.Writer, r *Report) {
	for _, b := range r.Backends {
		fmt.Fprintf(w, "\n=== backend #%d  url=%s  base=%s  elapsed=%s ===\n", b.Index, b.URL, b.BaseDN, b.Elapsed.Round(time.Millisecond))
		for i, s := range b.Steps {
			fmt.Fprintf(w, "  step %d: %-32s %-8s", i+1, s.Name, s.Status)
			if s.Duration > 0 {
				fmt.Fprintf(w, " (%s)", s.Duration.Round(time.Millisecond))
			}
			fmt.Fprintln(w)
			if s.Detail != "" {
				for _, line := range strings.Split(s.Detail, "\n") {
					fmt.Fprintf(w, "          %s\n", line)
				}
			}
			if s.Error != "" {
				for _, line := range strings.Split(s.Error, "\n") {
					fmt.Fprintf(w, "    err:  %s\n", line)
				}
			}
			if s.Hint != "" {
				for _, line := range strings.Split(s.Hint, "\n") {
					fmt.Fprintf(w, "    hint: %s\n", line)
				}
			}
		}
		if b.Failed {
			fmt.Fprintf(w, "  RESULT: FAIL\n")
		} else {
			fmt.Fprintf(w, "  RESULT: OK\n")
		}
	}
	fmt.Fprintln(w)
	if r.Failed {
		fmt.Fprintln(w, "OVERALL: FAIL")
	} else {
		fmt.Fprintln(w, "OVERALL: OK")
	}
}

// LoadConfigFile parses a multi-auth config file and returns the configs in
// declaration order. Used by the diagnose command when --config-file is set.
func LoadConfigFile(path string) ([]Config, error) {
	path = filepath.Clean(path)
	var c multiAuthConfig
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("unable to read config file %q: %w", path, err)
	}
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("invalid config file %q: %w", path, err)
	}
	if len(c.Configs) == 0 {
		return nil, errors.New("no configurations defined in config file")
	}
	return c.Configs, nil
}
