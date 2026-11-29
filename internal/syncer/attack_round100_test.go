// Red-team security hardening Round 100 — the etcd policy plane's credential
// split was only as wide as the literal "://" substring it tested for.
//
// R97.1 established that an endpoint credential must be (a) USED for etcd
// authentication and (b) REMOVED from the dial target, because clientv3
// authenticates only from Config.Username/Password while its own retry logger
// prints the target verbatim. `splitEndpointCredential` decided "is this a URL
// carrying userinfo?" with `strings.Contains(ep, "://")`, so every schemeless
// spelling fell through to `return ep, "", "", nil` and the raw string — secret
// included — was handed to clientv3 as the DIAL TARGET. Measured against
// clientv3 v3.6.12 with `//alice:<secret>@127.0.0.1:2379`:
//
//	{"logger":"etcd-client","msg":"retrying of unary invoker failed",
//	 "target":"etcd-endpoints://0xc0003285a0///alice:<secret>@127.0.0.1:2379",
//	 "error":"... dial tcp: address //alice:<secret>@127.0.0.1:2379: too many colons in address"}
//
// i.e. three harms from one missed shape: the credential is never presented to
// etcd (authentication silently off — an etcd that allows anonymous access
// then serves the policy that governs every packet), the address is not a
// host:port so the policy channel can never connect, and the secret lands in
// the container log stream exactly as R97.1 set out to prevent.
package syncer

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// ── R100.1: a schemeless endpoint carrying userinfo is REFUSED ──────────────
// Attacker model: anyone who can read the log stream, plus the compromised-etcd
// model of R51/R52 when authentication is silently absent. The endpoint is
// operator-supplied (a templated value, or a URL whose scheme was dropped while
// editing), so the safe reading is a configuration error — not a doomed dial
// target that publishes the credential.
func TestAttack_SchemelessEtcdEndpointCredentialIsRefused(t *testing.T) {
	const secret = "ROUND100ETCDSECRET"
	cases := []struct {
		name string
		ep   string
	}{
		{"protocol-relative", "//alice:" + secret + "@etcd-0.internal:2379"},
		{"scheme dropped", "alice:" + secret + "@etcd-0.internal:2379"},
		{"one-slash typo", "https:/alice:" + secret + "@etcd-0.internal:2379"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// The resolved client config is the exact boundary clientv3
			// receives: its Endpoints become the dial target its logger prints.
			cc, cerr := buildClientConfig(Config{Endpoints: []string{tc.ep}})
			if cerr == nil {
				for _, got := range cc.Endpoints {
					if strings.Contains(got, secret) || strings.Contains(got, "@") {
						t.Fatalf("credential reached clientv3's dial target %q — clientv3's retry logger prints that target verbatim, so the secret lands in the log stream", got)
					}
				}
				t.Fatalf("buildClientConfig accepted %q (Username=%q): the userinfo is ignored by clientv3, so etcd authentication is silently off and the dial address is not a host:port", tc.ep, cc.Username)
			}

			s, err := New(Config{Endpoints: []string{tc.ep}, Timeout: time.Second}, func(string) error { return nil })
			if err == nil {
				if s != nil {
					_ = s.Close()
				}
				t.Fatalf("New accepted %q: a policy plane that can never authenticate or connect must be a fatal configuration error, not a long-running process reporting 'etcd syncer started'", tc.ep)
			}
			if !errors.Is(err, ErrConfig) {
				t.Errorf("error is not ErrConfig, so main() would log a warning and carry on with a dead policy plane: %v", err)
			}
			if strings.Contains(err.Error(), secret) {
				t.Errorf("the refusal echoes the credential into the startup log: %v", err)
			}
			if !strings.Contains(err.Error(), "https://") {
				t.Errorf("the refusal does not name the supported spelling, so the operator cannot act on it: %v", err)
			}
		})
	}
}

// ── R100.2: a schemeless endpoint with a HALF credential is refused ─────────
// The sibling of R97's half-credential rule: "alice@etcd-0:2379" is userinfo
// with no password. clientv3 requires both fields, so this would connect
// anonymously (or, pre-fix, fail to dial at all) while a credential is
// configured in the endpoint list.
func TestAttack_SchemelessEtcdEndpointHalfCredentialRefused(t *testing.T) {
	for _, ep := range []string{"alice@etcd-0.internal:2379", "//alice@etcd-0.internal:2379"} {
		_, err := New(Config{Endpoints: []string{ep}, Timeout: time.Second}, func(string) error { return nil })
		if err == nil {
			t.Fatalf("New accepted %q: a username with no password authenticates as nobody", ep)
		}
		if !errors.Is(err, ErrConfig) {
			t.Errorf("New(%q) error is not ErrConfig: %v", ep, err)
		}
	}
}

// ── R100.3: the schemeless credential forms are refused with no host too ────
// "//@hostless" and "//@" are undiallable whether or not they carry a
// credential; pre-fix they reached clientv3 as literal addresses.
func TestAttack_SchemelessEtcdEndpointWithoutHostRefused(t *testing.T) {
	for _, ep := range []string{"//alice:ROUND100NOSECRET@", "//@"} {
		_, err := New(Config{Endpoints: []string{ep}, Timeout: time.Second}, func(string) error { return nil })
		if err == nil {
			t.Fatalf("New accepted the hostless schemeless endpoint %q: it can never be dialled", ep)
		}
		if !errors.Is(err, ErrConfig) {
			t.Errorf("New(%q) error is not ErrConfig: %v", ep, err)
		}
	}
}

// ── R100.4: the ordinary spellings are unchanged (no over-refusal) ─────────
// The refusal must not narrow the endpoints a real deployment uses: a bare
// host:port, an IPv6 literal, a unix socket and an https:// URL with userinfo
// all keep working (the last one via R97.1's split).
func TestAttack_LegitimateEtcdEndpointsStillAccepted(t *testing.T) {
	for _, ep := range []string{"etcd-0.internal:2379", "127.0.0.1:2379", "etcd-0", "[::1]:2379"} {
		cc, err := buildClientConfig(Config{Endpoints: []string{ep}})
		if err != nil {
			t.Fatalf("buildClientConfig(%q) refused a legitimate schemeless endpoint: %v", ep, err)
		}
		if got := cc.Endpoints[0]; got != ep {
			t.Errorf("endpoint rewritten: %q -> %q", ep, got)
		}
		if cc.Username != "" || cc.Password != "" {
			t.Errorf("%q produced a credential (user=%q)", ep, cc.Username)
		}
	}

	cc, err := buildClientConfig(Config{Endpoints: []string{"unix:///var/run/etcd.sock"}})
	if err != nil || cc.Endpoints[0] != "unix:///var/run/etcd.sock" {
		t.Fatalf("unix socket endpoint regressed: %v (%v)", cc.Endpoints, err)
	}

	// R97.1 regression: a URL-shaped endpoint still has its userinfo split out.
	const secret = "ROUND100URLSECRET"
	cc, err = buildClientConfig(Config{Endpoints: []string{"https://alice:" + secret + "@etcd-0.internal:2379"}})
	if err != nil {
		t.Fatalf("URL-shaped endpoint refused: %v", err)
	}
	if cc.Username != "alice" || cc.Password != secret {
		t.Errorf("R97.1 credential split regressed: user=%q passLen=%d", cc.Username, len(cc.Password))
	}
	if got := cc.Endpoints[0]; got != "https://etcd-0.internal:2379" {
		t.Errorf("R97.1 endpoint strip regressed: %q", got)
	}
}
