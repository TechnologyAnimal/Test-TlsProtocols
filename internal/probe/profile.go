package probe

import (
	"crypto/tls"
	"fmt"
	"slices"

	"github.com/TechnologyAnimal/Test-TlsProtocols/internal/evidence"
)

// Profile names (docs/specifications/tls-probing.md, "Profiles (v0.1)").
const (
	ProfileDefault = "default" // crypto/tls client defaults; represents the Go client, not a browser
	ProfileSSL30   = "ssl30"
	ProfileTLS10   = "tls10"
	ProfileTLS11   = "tls11"
	ProfileTLS12   = "tls12"
	ProfileTLS13   = "tls13"
)

const versionSSL30 = 0x0300

// profileVersion maps each profile to the single version it pins; 0 means the
// library default range.
var profileVersion = map[string]uint16{
	ProfileDefault: 0,
	ProfileSSL30:   versionSSL30,
	ProfileTLS10:   tls.VersionTLS10,
	ProfileTLS11:   tls.VersionTLS11,
	ProfileTLS12:   tls.VersionTLS12,
	ProfileTLS13:   tls.VersionTLS13,
}

// DefaultProfiles is used when Options.Profiles is empty. SSL 3.0 is probed
// only when asked for; it is always unsupported_by_scanner.
var DefaultProfiles = []string{ProfileDefault, ProfileTLS10, ProfileTLS11, ProfileTLS12, ProfileTLS13}

// Profiles lists every known profile name.
func Profiles() []string {
	out := make([]string, 0, len(profileVersion))
	for p := range profileVersion {
		out = append(out, p)
	}
	slices.Sort(out)
	return out
}

func checkProfiles(ps []string) error {
	seen := map[string]bool{}
	for _, p := range ps {
		if _, ok := profileVersion[p]; !ok {
			return fmt.Errorf("probe: unknown profile %q (known: %v)", p, Profiles())
		}
		if seen[p] {
			return fmt.Errorf("probe: profile %q listed twice", p)
		}
		seen[p] = true
	}
	return nil
}

// scannerCannot reports whether this build and mode cannot make the offer.
func scannerCannot(profile string, mode evidence.FIPS140Mode) (code, detail string, cannot bool) {
	v := profileVersion[profile]
	switch {
	case v == versionSSL30:
		return "scanner_unsupported", "Go crypto/tls has no SSL 3.0 client", true
	case mode != evidence.FIPS140Off && (v == tls.VersionTLS10 || v == tls.VersionTLS11):
		return "fips_mode_excluded", "FIPS 140-3 mode limits the client to TLS 1.2 and 1.3", true
	}
	return "", "", false
}

// requested is the configuration the profile asks for. Unset fields mean
// crypto/tls defaults.
func requested(profile, sni string) evidence.TLSConfig {
	c := evidence.TLSConfig{ServerName: sni}
	if v := profileVersion[profile]; v != 0 {
		c.Versions = []evidence.IANAValue{evidence.Version(v)}
	}
	return c
}

// effective is the part of the offer that is known after mode filtering. Only
// a pinned version is known; groups, suites and signature schemes follow
// crypto/tls defaults, which depend on the Go version, GODEBUG and FIPS mode
// (run limitation tls.effective_offer_partial). Nil means unknown.
func effective(profile, sni string) *evidence.TLSConfig {
	if profileVersion[profile] == 0 {
		return nil
	}
	c := requested(profile, sni)
	return &c
}

func clientConfig(profile, sni string) *tls.Config {
	v := profileVersion[profile]
	return &tls.Config{
		ServerName: sni,
		// Capture-only: record the presented chain; trust is evaluated later per
		// trust profile (ADR-005). Never used to protect data.
		InsecureSkipVerify: true,
		MinVersion:         v, // 0 = library default
		MaxVersion:         v,
		// No ClientSessionCache (no resumption), no ALPN, no ECH.
	}
}
