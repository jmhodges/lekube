package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
)

func TestConfigLoadGoldenPath(t *testing.T) {
	fakeInt := new(atomic.Int64)
	cl, c, err := newConfLoader("./testdata/test.json", fakeInt, fakeInt)
	if err != nil {
		t.Fatal(err)
	}
	c2 := cl.Get()
	if !cmp.Equal(c, c2) {
		t.Errorf("config pointers returned by newConfLoader and Get should be the same but were not")
	}
	email := "fake@example.com"
	if c.Email != email {
		t.Errorf("email: want %#v, got %#v", email, c.Email)
	}
	if !c.UseProd {
		t.Errorf("use_prod: want %t, got %t", true, c.UseProd)
	}
	if !c.AllowRemoteDebug {
		t.Errorf("allow_remote_debug: want %t, got %t", true, c.AllowRemoteDebug)
	}
	expectedCheck := 3 * time.Minute
	if c.ConfigCheckInterval != expectedCheck {
		t.Errorf("config_check_interval: want %s, got %s", expectedCheck, c.ConfigCheckInterval)
	}
	expectedRenewDur := 3 * time.Hour
	if c.StartRenewDur != expectedRenewDur {
		t.Errorf("start_renew_dur: want %s, got %s", expectedRenewDur, c.StartRenewDur)
	}
	expectedBootDelay := 2 * time.Minute
	if c.ConfigCheckBootDelay != expectedBootDelay {
		t.Errorf("config_check_boot_delay: want %s, got %s", expectedBootDelay, c.ConfigCheckBootDelay)
	}
	defaultNS := "default"
	stagingNS := "staging"

	secs := []*secretConf{
		{
			Namespace: defaultNS,
			Name:      "test",
			Domains:   []string{"example.com"},
		},
		{
			Namespace: defaultNS,
			Name:      "missingtest",
			UseRSA:    true,
			Domains:   []string{"www.example.com", "alt.example.com"},
		},
		{
			Namespace: stagingNS,
			Name:      "missingtest",
			Domains:   []string{"test.example.com"},
		},
		{
			Namespace:  stagingNS,
			Name:       "p384test",
			ECDSACurve: "P-384",
			Domains:    []string{"p384.example.com"},
		},
		{
			Namespace:  stagingNS,
			Name:       "p256test",
			ECDSACurve: "P-256",
			Domains:    []string{"p256.example.com"},
		},
	}

	if len(c.Secrets) != len(secs) {
		t.Fatalf("secrets: want %d secrets, got %d", len(secs), len(c.Secrets))
	}
	for i, sec := range secs {
		if !cmp.Equal(sec, c.Secrets[i]) {
			t.Errorf("secret %d: want %#v, got %#v", i, sec, c.Secrets[i])
		}
	}
}

func TestConfigLoadDefaultConfigCheckInterval(t *testing.T) {
	fakeInt := new(atomic.Int64)
	cl, c, err := newConfLoader("./testdata/no_config_check_interval.json", fakeInt, fakeInt)
	if err != nil {
		t.Fatal(err)
	}
	c2 := cl.Get()
	if !cmp.Equal(c, c2) {
		t.Errorf("config pointers returned by newConfLoader and Get should be the same but were not")
	}
	expected := 30 * time.Second
	if c.ConfigCheckInterval != expected {
		t.Errorf("default config_check_interval: want %s, got %s", expected, c.ConfigCheckInterval)
	}
	expectedRenewDur := 504 * time.Hour
	if c.StartRenewDur != expectedRenewDur {
		t.Errorf("default start_renew_dur: want %s, got %s", expectedRenewDur, c.StartRenewDur)
	}
	expectedBootDelay := 1 * time.Minute
	if c.ConfigCheckBootDelay != expectedBootDelay {
		t.Errorf("default config_check_boot_delay: want %s, got %s", expectedBootDelay, c.ConfigCheckBootDelay)
	}
}

func TestDisallowEmptyNamespaceInSecConfig(t *testing.T) {
	fakeInt := new(atomic.Int64)
	_, _, err := newConfLoader("testdata/no_ns.json", fakeInt, fakeInt)
	if err == nil {
		t.Fatal("should have errored but didn't")
	}
	expectedMsg := "no Namespace given for secret config at index 0 in \"secrets\""
	if err.Error() != expectedMsg {
		t.Errorf("want error %#v, got %#v", expectedMsg, err.Error())
	}
}

func TestValidateECDSACurve(t *testing.T) {
	useProd := true
	tests := []struct {
		name    string
		sec     secretConf
		wantErr string
	}{
		{"default", secretConf{}, ""},
		{"P-256", secretConf{ECDSACurve: "P-256"}, ""},
		{"P-384", secretConf{ECDSACurve: "P-384"}, ""},
		{"rsa", secretConf{UseRSA: true}, ""},
		{"P-521", secretConf{ECDSACurve: "P-521"}, `unknown ecdsa_curve "P-521" for secret ns:sec; must be "P-256" or "P-384"`},
		{"lowercase", secretConf{ECDSACurve: "p384"}, `unknown ecdsa_curve "p384" for secret ns:sec; must be "P-256" or "P-384"`},
		{"rsa and curve", secretConf{UseRSA: true, ECDSACurve: "P-384"}, "ecdsa_curve may not be set when use_rsa is true for secret ns:sec"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sec := tc.sec
			sec.Namespace = "ns"
			sec.Name = "sec"
			sec.Domains = []string{"example.com"}
			conf := &internalAllConf{
				Email:   "fake@example.com",
				UseProd: &useProd,
				Secrets: []*secretConf{&sec},
			}
			err := validateConf(conf)
			gotErr := ""
			if err != nil {
				gotErr = err.Error()
			}
			if gotErr != tc.wantErr {
				t.Errorf("want error %#v, got %#v", tc.wantErr, gotErr)
			}
		})
	}
}

func TestCertPublicKeyAlgoDoesntMatch(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaCert := &x509.Certificate{PublicKeyAlgorithm: x509.RSA, PublicKey: &rsaKey.PublicKey}
	p256Cert := &x509.Certificate{PublicKeyAlgorithm: x509.ECDSA, PublicKey: &p256Key.PublicKey}
	p384Cert := &x509.Certificate{PublicKeyAlgorithm: x509.ECDSA, PublicKey: &p384Key.PublicKey}

	tests := []struct {
		name     string
		cert     *x509.Certificate
		sec      *secretConf
		mismatch bool
	}{
		{"rsa wants rsa", rsaCert, &secretConf{UseRSA: true}, false},
		{"rsa wants p256", p256Cert, &secretConf{UseRSA: true}, true},
		{"default wants p384", p384Cert, &secretConf{}, false},
		{"default wants rsa", rsaCert, &secretConf{}, true},
		{"default wants p256", p256Cert, &secretConf{}, true},
		{"P-256 wants p256", p256Cert, &secretConf{ECDSACurve: "P-256"}, false},
		{"P-384 wants p384", p384Cert, &secretConf{ECDSACurve: "P-384"}, false},
		{"P-384 wants p256", p256Cert, &secretConf{ECDSACurve: "P-384"}, true},
		{"P-384 wants rsa", rsaCert, &secretConf{ECDSACurve: "P-384"}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := certPublicKeyAlgoDoesntMatch(tc.cert, tc.sec)
			if got != tc.mismatch {
				t.Errorf("want %t, got %t", tc.mismatch, got)
			}
		})
	}
}

func TestGenerateCertKey(t *testing.T) {
	tests := []struct {
		name       string
		sec        *secretConf
		pemType    string
		wantCurve  elliptic.Curve
		wantSigAlg x509.SignatureAlgorithm
	}{
		{"rsa", &secretConf{UseRSA: true}, "RSA PRIVATE KEY", nil, x509.SHA256WithRSA},
		{"default", &secretConf{}, "EC PRIVATE KEY", elliptic.P384(), x509.ECDSAWithSHA384},
		{"P-256", &secretConf{ECDSACurve: "P-256"}, "EC PRIVATE KEY", elliptic.P256(), x509.ECDSAWithSHA256},
		{"P-384", &secretConf{ECDSACurve: "P-384"}, "EC PRIVATE KEY", elliptic.P384(), x509.ECDSAWithSHA384},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			priv, pblock, sigAlg, err := generateCertKey(tc.sec)
			if err != nil {
				t.Fatal(err)
			}
			if pblock.Type != tc.pemType {
				t.Errorf("pem type: want %#v, got %#v", tc.pemType, pblock.Type)
			}
			if sigAlg != tc.wantSigAlg {
				t.Errorf("sigAlg: want %s, got %s", tc.wantSigAlg, sigAlg)
			}
			der, err := createCSR([]string{"example.com"}, priv, sigAlg)
			if err != nil {
				t.Fatal(err)
			}
			csr, err := x509.ParseCertificateRequest(der)
			if err != nil {
				t.Fatal(err)
			}
			if err := csr.CheckSignature(); err != nil {
				t.Fatal(err)
			}
			if tc.wantCurve == nil {
				if _, ok := csr.PublicKey.(*rsa.PublicKey); !ok {
					t.Fatalf("want RSA public key, got %T", csr.PublicKey)
				}
				return
			}
			pub, ok := csr.PublicKey.(*ecdsa.PublicKey)
			if !ok {
				t.Fatalf("want ECDSA public key, got %T", csr.PublicKey)
			}
			if pub.Curve != tc.wantCurve {
				t.Errorf("curve: want %s, got %s", tc.wantCurve.Params().Name, pub.Curve.Params().Name)
			}
		})
	}
}

func TestBlockedRequest(t *testing.T) {
	type testcase struct {
		path       string
		remoteAddr string
		blocked    bool
	}
	tests := []testcase{
		{"/debug", "93.184.216.34", true},
		{"/debug/", "93.184.216.34", true},
		{"/debug/foobar", "93.184.216.34", true},
		{"/", "93.184.216.34", false},
		{"/foobar", "93.184.216.34", false},
		{"/debug", "127.0.0.1", false},
		{"/debug/", "127.0.0.1", false},
		{"/debug/foobar", "127.0.0.1", false},
		{"/", "127.0.0.1", false},
		{"/foobar", "127.0.0.1", false},
	}
	for _, tc := range tests {
		r := httptest.NewRequest("GET", tc.path, nil)
		r.RemoteAddr = tc.remoteAddr + ":1111"
		actual := isBlockedRequest(r)
		if actual != tc.blocked {
			t.Errorf("path %s, remote addr %s: want %t, got %t", tc.path, r.RemoteAddr, tc.blocked, actual)
		}
	}
}
