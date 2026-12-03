package main

import (
	"bytes"
	"log/slog"
	"os"
	"strings"
	"testing"

	"filippo.io/age"
)

// TestPostQuantum covers post-quantum hybrid (ML-KEM-768 + X25519) age keys,
// generated with `age-keygen -pq`
func TestPostQuantum(t *testing.T) {
	get := func(t *testing.T, envFile string, identities ...string) string {
		t.Helper()
		buf := &bytes.Buffer{}
		output = buf
		cmd := &Get{EnvFile: envFile, Identities: identities}
		if err := cmd.Run(); err != nil {
			t.Fatal(err)
		}
		return buf.String()
	}

	t.Run("set and get with a recipient file", func(t *testing.T) {
		os.Remove("testdata/.env_pq.ace")
		cmd := &Set{EnvFile: "testdata/.env_pq.ace", RecipientFiles: []string{"testdata/recipients_pq12.txt"}, EnvPairs: []string{"A=1", "B=2"}}
		if err := cmd.Run(); err != nil {
			t.Fatal(err)
		}
		for _, id := range []string{"testdata/identity_pq1", "testdata/identity_pq2"} {
			if got, want := get(t, "testdata/.env_pq.ace", id), "A=1\nB=2\n"; got != want {
				t.Fatalf("%s: got %q, want %q", id, got, want)
			}
		}
		if got := get(t, "testdata/.env_pq.ace", "testdata/identity1"); got != "" {
			t.Fatalf("expected no output for a non-recipient, got %q", got)
		}
	})

	t.Run("set with a recipient flag", func(t *testing.T) {
		rec, err := os.ReadFile("testdata/recipients_pq2.txt")
		if err != nil {
			t.Fatal(err)
		}
		os.Remove("testdata/.env_pq_flag.ace")
		cmd := &Set{EnvFile: "testdata/.env_pq_flag.ace", RecipientFiles: []string{"testdata/recipients_pq1.txt"}, Recipients: []string{strings.TrimSpace(string(rec))}, EnvPairs: []string{"A=1"}}
		if err := cmd.Run(); err != nil {
			t.Fatal(err)
		}
		if got, want := get(t, "testdata/.env_pq_flag.ace", "testdata/identity_pq2"), "A=1\n"; got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	t.Run("mixing classic and post-quantum recipients fails", func(t *testing.T) {
		os.Remove("testdata/.env_pq_mixed.ace")
		cmd := &Set{EnvFile: "testdata/.env_pq_mixed.ace", RecipientFiles: []string{"testdata/recipients1.txt", "testdata/recipients_pq1.txt"}, EnvPairs: []string{"A=1"}}
		err := cmd.Run()
		if err == nil || !strings.Contains(err.Error(), "post-quantum") {
			t.Fatalf("expected an error about mixing post-quantum and classic recipients, got: %v", err)
		}
	})

	t.Run("rotate from classic to post-quantum", func(t *testing.T) {
		os.Remove("testdata/.env_pq_rotate.ace")
		for _, cmd := range []*Set{
			{EnvFile: "testdata/.env_pq_rotate.ace", RecipientFiles: []string{"testdata/recipients1.txt"}, EnvPairs: []string{"A=1", "B=2"}},
			{EnvFile: "testdata/.env_pq_rotate.ace", RecipientFiles: []string{"testdata/recipients12.txt"}, EnvPairs: []string{"A=3"}},
		} {
			if err := cmd.Run(); err != nil {
				t.Fatal(err)
			}
		}
		cmd := &Rotate{EnvFile: "testdata/.env_pq_rotate.ace", RecipientFiles: []string{"testdata/recipients_pq1.txt"}, Identities: []string{"testdata/identity1"}}
		if err := cmd.Run(); err != nil {
			t.Fatal(err)
		}
		if got, want := get(t, "testdata/.env_pq_rotate.ace", "testdata/identity_pq1"), "A=3\nB=2\n"; got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
		if got := get(t, "testdata/.env_pq_rotate.ace", "testdata/identity1"); got != "" {
			t.Fatalf("expected the classic identity to no longer match, got %q", got)
		}
	})
}

func TestWarnOnSelfLockout(t *testing.T) {
	x25519, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	hybrid, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	otherHybrid, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name       string
		identities []age.Identity
		recipients []age.Recipient
		warn       bool
	}{
		{"x25519 kept", []age.Identity{x25519}, []age.Recipient{x25519.Recipient()}, false},
		{"x25519 removed", []age.Identity{x25519}, []age.Recipient{hybrid.Recipient()}, true},
		{"hybrid kept", []age.Identity{x25519, hybrid}, []age.Recipient{otherHybrid.Recipient(), hybrid.Recipient()}, false},
		{"hybrid removed", []age.Identity{hybrid}, []age.Recipient{otherHybrid.Recipient()}, true},
	}
	defer slog.SetDefault(slog.Default())
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			buf := &bytes.Buffer{}
			slog.SetDefault(slog.New(slog.NewTextHandler(buf, nil)))
			warnOnSelfLockout(tt.identities, tt.recipients)
			if got := buf.Len() > 0; got != tt.warn {
				t.Fatalf("warned = %v, want %v (log: %q)", got, tt.warn, buf.String())
			}
		})
	}
}

func TestWarnOnClassicRecipients(t *testing.T) {
	x25519, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	hybrid, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name       string
		recipients []age.Recipient
		warn       bool
	}{
		{"classic", []age.Recipient{x25519.Recipient()}, true},
		{"post-quantum", []age.Recipient{hybrid.Recipient()}, false},
	}
	defer slog.SetDefault(slog.Default())
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			buf := &bytes.Buffer{}
			slog.SetDefault(slog.New(slog.NewTextHandler(buf, nil)))
			warnOnClassicRecipients(tt.recipients)
			if got := strings.Contains(buf.String(), "age-keygen -pq"); got != tt.warn {
				t.Fatalf("warned = %v, want %v (log: %q)", got, tt.warn, buf.String())
			}
		})
	}
}
