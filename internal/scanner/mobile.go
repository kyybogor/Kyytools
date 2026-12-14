package scanner

import (
	"archive/zip"
	"context"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/kyybogor/Kyytools/internal/models"
	"github.com/kyybogor/Kyytools/internal/safety"
)

// MobileScanModule performs static security & bug analysis on .apk and .ipa (Xcode Swift) archives.
type MobileScanModule struct{}

func (m *MobileScanModule) Name() string { return "mobile_scan" }
func (m *MobileScanModule) Description() string {
	return "Static analysis file .apk & .ipa (Xcode Swift): manifest/Info.plist, ATS, debug flags, hardcoded secrets, dan URL tidak aman"
}

type mobileRule struct {
	title    string
	category string
	severity models.Severity
	re       *regexp.Regexp
	rec      string
}

var (
	secretRules = []mobileRule{
		{
			title:    "Hardcoded AWS Access Key",
			category: "Hardcoded Secret",
			severity: models.SeverityCritical,
			re:       regexp.MustCompile(`AKIA[0-9A-Z]{16}`),
			rec:      "Hapus AWS Access Key dari binary/config dan gunakan temporary credentials atau backend proxy.",
		},
		{
			title:    "Hardcoded Google/Firebase API Key",
			category: "Hardcoded Secret",
			severity: models.SeverityHigh,
			re:       regexp.MustCompile(`AIza[0-9A-Za-z\-_]{35}`),
			rec:      "Batasi API Key dengan package/bundle restriction atau pindahkan ke backend.",
		},
		{
			title:    "Hardcoded Private Key",
			category: "Hardcoded Secret",
			severity: models.SeverityCritical,
			re:       regexp.MustCompile(`-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----`),
			rec:      "Jangan pernah menyertakan private key di dalam package aplikasi mobile.",
		},
		{
			title:    "Hardcoded Stripe/GitHub Token",
			category: "Hardcoded Secret",
			severity: models.SeverityHigh,
			re:       regexp.MustCompile(`(sk_live_[0-9a-zA-Z]{24,}|ghp_[0-9a-zA-Z]{36})`),
			rec:      "Revoke token yang terekspos dan simpan secret di server-side.",
		},
		{
			title:    "Cleartext HTTP URL",
			category: "Insecure Communication",
			severity: models.SeverityMedium,
			re:       regexp.MustCompile(`http://[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}[^\s"'<>]*`),
			rec:      "Gunakan HTTPS (TLS) untuk seluruh endpoint API agar trafik tidak dapat disadap (MITM).",
		},
	}

	apkRules = []mobileRule{
		{
			title:    "Android Debuggable Enabled",
			category: "Mobile Misconfiguration",
			severity: models.SeverityHigh,
			re:       regexp.MustCompile(`(?i)android:debuggable\s*=\s*["']true["']`),
			rec:      "Pastikan android:debuggable=\"false\" pada build release.",
		},
		{
			title:    "Android AllowBackup Enabled",
			category: "Mobile Misconfiguration",
			severity: models.SeverityMedium,
			re:       regexp.MustCompile(`(?i)android:allowBackup\s*=\s*["']true["']`),
			rec:      "Set android:allowBackup=\"false\" untuk mencegah ekstraksi data aplikasi via ADB backup.",
		},
		{
			title:    "Android Cleartext Traffic Permitted",
			category: "Insecure Communication",
			severity: models.SeverityHigh,
			re:       regexp.MustCompile(`(?i)(cleartextTrafficPermitted\s*=\s*["']true["']|usesCleartextTraffic\s*=\s*["']true["'])`),
			rec:      "Nonaktifkan cleartextTrafficPermitted dan gunakan HTTPS secara eksklusif.",
		},
	}

	ipaRules = []mobileRule{
		{
			title:    "iOS App Transport Security (ATS) Disabled",
			category: "Insecure Communication",
			severity: models.SeverityHigh,
			re:       regexp.MustCompile(`NSAllowsArbitraryLoads`),
			rec:      "Hapus NSAllowsArbitraryLoads atau batasi hanya untuk domain tertentu di Info.plist.",
		},
		{
			title:    "iOS ATS Arbitrary Loads in WebContent",
			category: "Insecure Communication",
			severity: models.SeverityMedium,
			re:       regexp.MustCompile(`NSAllowsArbitraryLoadsInWebContent`),
			rec:      "Pastikan WebView hanya memuat konten HTTPS yang tepercaya.",
		},
		{
			title:    "iOS File Sharing Enabled (UIFileSharingEnabled)",
			category: "Data Exposure",
			severity: models.SeverityMedium,
			re:       regexp.MustCompile(`UIFileSharingEnabled`),
			rec:      "Nonaktifkan UIFileSharingEnabled jika aplikasi tidak membutuhkan akses file via Finder/iTunes.",
		},
		{
			title:    "iOS Debuggable Provisioning (get-task-allow)",
			category: "Mobile Misconfiguration",
			severity: models.SeverityHigh,
			re:       regexp.MustCompile(`get-task-allow`),
			rec:      "Gunakan provisioning profile Distribution (App Store / Ad-Hoc) untuk build release, bukan Development.",
		},
	}
)

func (m *MobileScanModule) Run(ctx context.Context, target *models.Target, profile *models.ScanProfile, val *safety.ScopeValidator) ([]models.Finding, error) {
	path := target.CanonicalURL
	if path == "" {
		path = target.RawInput
	}

	r, err := zip.OpenReader(path)
	if err != nil {
		return nil, fmt.Errorf("gagal membuka arsip mobile '%s': %w", path, err)
	}
	defer r.Close()

	ext := strings.ToLower(filepath.Ext(path))
	isIPA := ext == ".ipa"

	var findings []models.Finding
	seen := make(map[string]bool)
	hasSwift := false

	for _, f := range r.File {
		if ctx.Err() != nil {
			return findings, ctx.Err()
		}
		if f.FileInfo().IsDir() {
			continue
		}
		if strings.Contains(f.Name, "libswift") || strings.Contains(f.Name, "Swift") {
			hasSwift = true
		}

		// ponytail: cap per-entry read at 10MB to avoid OOM on large media assets
		rc, err := f.Open()
		if err != nil {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(rc, 10<<20))
		rc.Close()
		if err != nil || len(data) == 0 {
			continue
		}
		content := string(data)

		rules := secretRules
		if isIPA {
			rules = append(rules, ipaRules...)
		} else {
			rules = append(rules, apkRules...)
		}

		for _, rule := range rules {
			if match := rule.re.FindString(content); match != "" {
				key := rule.title + "|" + f.Name
				if seen[key] {
					continue
				}
				seen[key] = true
				findings = append(findings, models.Finding{
					ModuleName:     m.Name(),
					Title:          rule.title,
					Category:       rule.category,
					Severity:       rule.severity,
					Confidence:     models.ConfidenceFirm,
					Description:    fmt.Sprintf("Ditemukan indikasi %s di dalam file '%s'.", rule.title, f.Name),
					Evidence:       fmt.Sprintf("File: %s | Match: %s", f.Name, truncateEvidence(match, 80)),
					Remediation:    rule.rec,
				})
			}
		}
	}

	if isIPA && hasSwift {
		findings = append(findings, models.Finding{
			ModuleName:     m.Name(),
			Title:          "Xcode Swift Runtime Detected",
			Category:       "Mobile Info",
			Severity:       models.SeverityInfo,
			Confidence:     models.ConfidenceCertain,
			Description:    "Arsip .ipa terdeteksi menggunakan runtime/library Swift (Xcode).",
			Evidence:       fmt.Sprintf("Archive: %s (%d entries)", filepath.Base(path), len(r.File)),
			Remediation:    "Pastikan binary dikompilasi dengan optimasi release dan bitcode/symbols stripped.",
		})
	}

	return findings, nil
}

func truncateEvidence(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}
