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
			title:    "Hardcoded Stripe/GitHub/JWT Token",
			category: "Hardcoded Secret",
			severity: models.SeverityHigh,
			re:       regexp.MustCompile(`(sk_live_[0-9a-zA-Z]{24,}|ghp_[0-9a-zA-Z]{36}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})`),
			rec:      "Revoke token/JWT yang terekspos dan jangan simpan kredensial statis di client.",
		},
		{
			title:    "Hardcoded Credentials in URL",
			category: "Hardcoded Secret",
			severity: models.SeverityCritical,
			re:       regexp.MustCompile(`https?://[^/\s:@]+:[^/\s@]+@[a-zA-Z0-9.-]+`),
			rec:      "Hapus username/password dari URL dan gunakan autentikasi token yang aman.",
		},
		{
			title:    "Exposed Firebase / Supabase Backend URL",
			category: "Backend Exposure",
			severity: models.SeverityMedium,
			re:       regexp.MustCompile(`https://[a-zA-Z0-9-]+\.(firebaseio\.com|supabase\.co)`),
			rec:      "Pastikan Firebase Security Rules atau Supabase RLS aktif dan tidak mengizinkan akses publik.",
		},
		{
			title:    "SSL/TLS Certificate Validation Bypass (MITM)",
			category: "Insecure Communication",
			severity: models.SeverityCritical,
			re:       regexp.MustCompile(`(TrustAllCerts|X509TrustManager|allowsAnyHTTPSCertificate|onReceivedSslError|badCertificateCallback|kSecTrustResultProceed)`),
			rec:      "Jangan menonaktifkan validasi sertifikat SSL/TLS; terapkan certificate pinning pada production.",
		},
		{
			title:    "Weak Cryptography Algorithm (MD5/SHA1/DES/ECB)",
			category: "Weak Cryptography",
			severity: models.SeverityMedium,
			re:       regexp.MustCompile(`\b(AES/ECB|DES/|DESede|Cipher\.getInstance\(["']AES["']\)|CCAlgorithm\(kCCAlgorithmDES\)|Insecure\.MD5|Insecure\.SHA1)\b`),
			rec:      "Gunakan AES-GCM atau ChaCha20-Poly1305 untuk enkripsi dan SHA-256+ untuk hashing.",
		},
		{
			title:    "Insecure WebView Configuration",
			category: "Mobile Vulnerability",
			severity: models.SeverityHigh,
			re:       regexp.MustCompile(`(setAllowUniversalAccessFromFileURLs\(true\)|setAllowFileAccessFromFileURLs\(true\)|addJavascriptInterface)`),
			rec:      "Nonaktifkan akses file universal di WebView dan batasi JavaScript bridge hanya untuk origin tepercaya.",
		},
		{
			title:    "Cleartext HTTP URL",
			category: "Insecure Communication",
			severity: models.SeverityMedium,
			re:       regexp.MustCompile(`http://[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}[^\s"'<>]*`),
			rec:      "Gunakan HTTPS (TLS) untuk seluruh endpoint API agar trafik tidak dapat disadap (MITM).",
		},
		{
			title:    "Hardcoded Localhost / Dev Emulator URL (Bug)",
			category: "Mobile Bug",
			severity: models.SeverityMedium,
			re:       regexp.MustCompile(`https?://(localhost|127\.0\.0\.1|10\.0\.2\.2)(:[0-9]+)?`),
			rec:      "Ganti URL localhost/emulator dengan endpoint production/staging via environment config.",
		},
		{
			title:    "Leftover Debug Log / Print Statement (Bug)",
			category: "Mobile Bug",
			severity: models.SeverityLow,
			re:       regexp.MustCompile(`(?m)\b(NSLog|Log\.d|Log\.v|debugPrint|console\.log)\s*\(`),
			rec:      "Hapus debug logging pada build release agar tidak membocorkan data atau membebani performa.",
		},
		{
			title:    "Unresolved TODO / FIXME / BUG Marker",
			category: "Mobile Bug",
			severity: models.SeverityInfo,
			re:       regexp.MustCompile(`(?i)\b(TODO|FIXME|HACK|XXX)\b[:\s].{3,60}`),
			rec:      "Tinjau dan selesaikan marker TODO/FIXME sebelum rilis produksi.",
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
		if f.UncompressedSize64 > 10<<20 {
			findings = append(findings, models.Finding{
				ModuleName:  m.Name(),
				Title:       "Oversized Asset File (>10MB) (Bug)",
				Category:    "Mobile Bug",
				Severity:    models.SeverityLow,
				Confidence:  models.ConfidenceCertain,
				Description: fmt.Sprintf("File '%s' berukuran %.1f MB, berpotensi menyebabkan bloat/OOM.", f.Name, float64(f.UncompressedSize64)/(1024*1024)),
				Evidence:    fmt.Sprintf("File: %s | Size: %d bytes", f.Name, f.UncompressedSize64),
				Remediation: "Kompres atau pecah asset berukuran besar.",
			})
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
		// ponytail: binary AndroidManifest.xml uses UTF-16LE; strip null bytes for XML/arsc so regexes match
		if strings.HasSuffix(f.Name, ".xml") || strings.HasSuffix(f.Name, ".arsc") {
			content = strings.ReplaceAll(content, "\x00", "")
		}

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
