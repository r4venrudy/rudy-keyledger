package keyledger

import (
	"strings"
	"testing"
)

func TestPolicyRequireForcedCommand(t *testing.T) {
	key := "ssh-ed25519 " + ed(7) + " fixture"
	for _, test := range []struct {
		prefix   string
		warnings int
	}{
		{"", 1},
		{"restrict ", 1},
		{"command ", 1},
		{"command=\"\" ", 0},
		{"command=\"internal-sftp\" ", 0},
		{"COMMAND=\"echo ok\",restrict ", 0},
	} {
		input := test.prefix + key
		result, err := Read(strings.NewReader(input), Policy{RequireForcedCommand: true})
		if err != nil {
			t.Fatal(err)
		}
		found := 0
		for _, issue := range result.Issues {
			if issue.Code == "forced-command-required" {
				found++
				if issue.Line != 1 || issue.Fingerprint != result.Entries[0].Fingerprint {
					t.Fatal(issue)
				}
			}
		}
		if found != test.warnings {
			t.Fatal(test.prefix, result.Issues)
		}
		if Compare(load(t, input), result).Changed {
			t.Fatal("policy altered authorization identity")
		}
		if result.Entries[0].Comment != "fixture" {
			t.Fatal("lost comment evidence")
		}
	}
}

func TestPolicyForbidEnvironment(t *testing.T) {
	key := "ssh-ed25519 " + ed(7) + " fixture"
	for _, test := range []struct {
		prefix   string
		warnings int
	}{
		{"environment=\"A=x\" ", 1},
		{"ENVIRONMENT=\"A=x\",environment=\"B=y\" ", 1},
		{"", 0},
		{"restrict ", 0},
		{"command=\"environment\" ", 0},
	} {
		input := test.prefix + key
		result, err := Read(strings.NewReader(input), Policy{ForbidEnvironment: true})
		if err != nil {
			t.Fatal(err)
		}
		found := 0
		for _, issue := range result.Issues {
			if issue.Code == "environment-forbidden" {
				found++
				if issue.Line != 1 || issue.Fingerprint != result.Entries[0].Fingerprint {
					t.Fatal(issue)
				}
			}
		}
		if found != test.warnings {
			t.Fatal(test.prefix, result.Issues)
		}
		if Compare(load(t, input), result).Changed {
			t.Fatal("policy altered authorization identity")
		}
		if result.Entries[0].Comment != "fixture" {
			t.Fatal("lost comment evidence")
		}
	}
}

func TestPolicyForbidForwardingOverrides(t *testing.T) {
	key := "ssh-ed25519 " + ed(7) + " fixture"
	for _, test := range []struct {
		prefix   string
		warnings int
	}{
		{"agent-forwarding ", 1},
		{"port-forwarding ", 1},
		{"X11-forwarding ", 1},
		{"restrict,port-forwarding ", 1},
		{"port-forwarding,restrict ", 1},
		{"", 0},
		{"restrict ", 0},
		{"no-agent-forwarding,no-port-forwarding,no-X11-forwarding ", 0},
	} {
		input := test.prefix + key
		result, err := Read(strings.NewReader(input), Policy{ForbidForwardingOverrides: true})
		if err != nil {
			t.Fatal(err)
		}
		found := 0
		for _, issue := range result.Issues {
			if issue.Code == "forwarding-override-forbidden" {
				found++
				if issue.Line != 1 || issue.Fingerprint != result.Entries[0].Fingerprint {
					t.Fatal(issue)
				}
			}
		}
		if found != test.warnings {
			t.Fatal(test.prefix, result.Issues)
		}
		if Compare(load(t, input), result).Changed {
			t.Fatal("policy altered authorization identity")
		}
		if result.Entries[0].Comment != "fixture" {
			t.Fatal("lost comment evidence")
		}
	}
}

func TestPolicyForbidTouchBypass(t *testing.T) {
	key := "ssh-ed25519 " + ed(7) + " fixture"
	for _, test := range []struct {
		prefix   string
		warnings int
	}{
		{"no-touch-required ", 1},
		{"cert-authority,no-touch-required ", 1},
		{"", 0},
		{"verify-required ", 0},
		{"restrict ", 0},
	} {
		input := test.prefix + key
		result, err := Read(strings.NewReader(input), Policy{ForbidTouchBypass: true})
		if err != nil {
			t.Fatal(err)
		}
		found := 0
		for _, issue := range result.Issues {
			if issue.Code == "touch-bypass-forbidden" {
				found++
				if issue.Line != 1 || issue.Fingerprint != result.Entries[0].Fingerprint {
					t.Fatal(issue)
				}
			}
		}
		if found != test.warnings {
			t.Fatal(test.prefix, result.Issues)
		}
		if Compare(load(t, input), result).Changed {
			t.Fatal("policy altered authorization identity")
		}
		if result.Entries[0].Comment != "fixture" {
			t.Fatal("lost comment evidence")
		}
	}
}

func TestPolicyRequireFromClause(t *testing.T) {
	key := "ssh-ed25519 " + ed(7) + " fixture"
	for _, test := range []struct {
		prefix   string
		warnings int
	}{
		{"", 1},
		{"restrict ", 1},
		{"from ", 1},
		{"from=\"\" ", 0},
		{"from=\"*\" ", 0},
		{"FROM=\"192.0.2.0/24\" ", 0},
	} {
		input := test.prefix + key
		result, err := Read(strings.NewReader(input), Policy{RequireFromClause: true})
		if err != nil {
			t.Fatal(err)
		}
		found := 0
		for _, issue := range result.Issues {
			if issue.Code == "from-clause-required" {
				found++
				if issue.Line != 1 || issue.Fingerprint != result.Entries[0].Fingerprint {
					t.Fatal(issue)
				}
			}
		}
		if found != test.warnings {
			t.Fatal(test.prefix, result.Issues)
		}
		if Compare(load(t, input), result).Changed {
			t.Fatal("policy altered authorization identity")
		}
		if result.Entries[0].Comment != "fixture" {
			t.Fatal("lost comment evidence")
		}
	}
}
