package syncer

import (
	"net/url"
	"testing"
)

// FuzzEndpointCredentialSplit guards the R97.1/R100 contract of the endpoint
// parser: a credential in --etcd-endpoints is used for etcd authentication and
// must never survive in the dial target (clientv3's retry logger prints that
// target, and the dial error, verbatim).
//
// The oracle is structural — the only sound way to state it:
//
//   - the returned endpoint must parse with NO userinfo component, and
//   - the split must be a fixed point: re-splitting the returned endpoint
//     yields no credential at all.
//
// A substring check ("the password must not appear") is unsound here: a
// password can legitimately equal the host, a port or a path segment, and a
// fragment/query can legitimately contain '@'. That mistake produced two false
// positives while this fuzzer was being written — which is itself the R84
// lesson that a property test must match the structural shape.
func FuzzEndpointCredentialSplit(f *testing.F) {
	for _, s := range []string{
		"https://alice:secret@etcd-0.internal:2379",
		"http://127.0.0.1:2379",
		"etcd-0.internal:2379",
		"etcd-0",
		"[::1]:2379",
		"unix:///var/run/etcd.sock",
		"unixs:///var/run/etcd.sock",
		"https://:pw@h",
		"https://alice:pw@",
		"https://[::1]:2379",
		"",
		" ",
		"://",
		"//alice:secret@etcd-0:2379",
		"alice:secret@etcd-0:2379",
		"alice@etcd-0:2379",
		"//@",
		"https:/alice:secret@h:2379",
		"https://a:b@[::1]:1/x?y#z",
		"A://aaa:***@aaaa#@",
		"https://user:p@ss@host",
		"https://h/p?q=a@b",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		ep, user, pass, err := splitEndpointCredential(raw)
		if err != nil {
			// A refusal is always safe: the caller fails closed at startup.
			return
		}
		// Invariant 1: nothing that reaches clientv3 may carry userinfo.
		if u, perr := url.Parse(ep); perr == nil && u.User != nil {
			t.Fatalf("userinfo survived into the dial target %q (raw %q)", ep, raw)
		}
		// Invariant 2: the split is idempotent — the returned endpoint carries
		// no credential, so re-splitting it can find none.
		if ep2, user2, pass2, err2 := splitEndpointCredential(ep); err2 == nil {
			if user2 != "" || pass2 != "" {
				t.Fatalf("credential survived re-split: %q -> user=%q (via %q from raw %q)", ep, user2, ep2, raw)
			}
		}
		_ = user
		_ = pass
	})
}
