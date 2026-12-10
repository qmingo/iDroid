// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeTestZIP(t *testing.T, entries map[string]struct {
	method uint16
	data   []byte
}) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "test.ipsw")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for name, e := range entries {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: e.method})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(e.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestOpenIPSWValidationAndSectionRead(t *testing.T) {
	sysData := []byte("system-image-payload-0123456789")
	cryData := []byte("cryptex-image-payload-abcdef")
	dtData := []byte("devicetree-payload")

	p := writeTestZIP(t, map[string]struct {
		method uint16
		data   []byte
	}{
		systemImage:        {zip.Store, sysData},
		cryptexImage:       {zip.Store, cryData},
		ipswDeviceTreePath: {zip.Deflate, dtData},
	})

	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	src, err := openIPSWFileExpected(f, uint64(len(sysData)), uint64(len(cryData)))
	if err != nil {
		f.Close()
		t.Fatalf("openIPSWFileExpected failed: %v", err)
	}
	defer src.Close()

	im, err := src.openImage(src.system, "")
	if err != nil {
		t.Fatalf("openImage system failed: %v", err)
	}
	buf := make([]byte, len(sysData))
	if _, err := im.source.ReadAt(buf, 0); err != nil {
		t.Fatalf("ReadAt system failed: %v", err)
	}
	if !bytes.Equal(buf, sysData) {
		t.Fatalf("system payload mismatch: got %q want %q", buf, sysData)
	}
	im.Close()

	gotDT, err := src.readDeviceTree()
	if err != nil {
		t.Fatalf("readDeviceTree failed: %v", err)
	}
	if !bytes.Equal(gotDT, dtData) {
		t.Fatalf("devicetree mismatch: got %q want %q", gotDT, dtData)
	}
}

func TestOpenIPSWRejectsWrongArchive(t *testing.T) {
	// Missing members
	p := writeTestZIP(t, map[string]struct {
		method uint16
		data   []byte
	}{
		"BuildManifest.plist": {zip.Deflate, []byte("plist")},
	})
	if _, err := openIPSWPath(p); err == nil || !strings.Contains(err.Error(), "wrong IPSW") {
		t.Fatalf("expected wrong IPSW error, got %v", err)
	}

	// Deflated system image (must be Store for zero-copy SectionReader)
	p2 := writeTestZIP(t, map[string]struct {
		method uint16
		data   []byte
	}{
		systemImage:        {zip.Deflate, []byte("sys")},
		cryptexImage:       {zip.Store, []byte("cry")},
		ipswDeviceTreePath: {zip.Deflate, []byte("dt")},
	})
	f, err := os.Open(p2)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := openIPSWFileExpected(f, 3, 3); err == nil || !strings.Contains(err.Error(), "unexpected system image") {
		t.Fatalf("expected unexpected system image error, got %v", err)
	}
}
