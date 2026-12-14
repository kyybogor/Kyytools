package tests

import (
	"archive/zip"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/kyybogor/Kyytools/internal/models"
	"github.com/kyybogor/Kyytools/internal/safety"
	"github.com/kyybogor/Kyytools/internal/scanner"
	"github.com/kyybogor/Kyytools/internal/target"
)

func writeTestZip(t *testing.T, path string, files map[string]string) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zw := zip.NewWriter(f)
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestMobileScanAPKAndIPA(t *testing.T) {
	dir := t.TempDir()
	apkPath := filepath.Join(dir, "app.apk")
	ipaPath := filepath.Join(dir, "app.ipa")

	writeTestZip(t, apkPath, map[string]string{
		"AndroidManifest.xml": `<manifest android:debuggable="true" android:allowBackup="true">http://api.example.com/v1</manifest>`,
		"assets/config.json":  `{"aws":"AKIAIOSFODNN7EXAMPLE"}`,
	})
	writeTestZip(t, ipaPath, map[string]string{
		"Payload/MyApp.app/Info.plist":               `<plist><key>NSAllowsArbitraryLoads</key><true/></plist>`,
		"Payload/MyApp.app/Frameworks/libswiftCore.dylib": "swift",
	})

	parser := target.NewParser(safety.NewScopeValidator(models.ScopeConfig{}))
	mod := &scanner.MobileScanModule{}

	apkTarget, err := parser.Parse(context.Background(), apkPath)
	if err != nil || apkTarget.Type != models.TargetTypeFile {
		t.Fatalf("expected FILE target for apk, got %v, err=%v", apkTarget, err)
	}
	apkFindings, err := mod.Run(context.Background(), apkTarget, &models.ScanProfile{}, nil)
	if err != nil || len(apkFindings) < 3 {
		t.Fatalf("expected >=3 apk findings, got %d, err=%v", len(apkFindings), err)
	}

	ipaTarget, err := parser.Parse(context.Background(), ipaPath)
	if err != nil || ipaTarget.Type != models.TargetTypeFile {
		t.Fatalf("expected FILE target for ipa, got %v, err=%v", ipaTarget, err)
	}
	ipaFindings, err := mod.Run(context.Background(), ipaTarget, &models.ScanProfile{}, nil)
	if err != nil || len(ipaFindings) < 2 {
		t.Fatalf("expected >=2 ipa findings, got %d, err=%v", len(ipaFindings), err)
	}
}

