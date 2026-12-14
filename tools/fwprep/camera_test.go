// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/blacktop/go-plist"
)

func TestCameraInstallAndUpgrade(t *testing.T) {
	root := t.TempDir()
	profilePath := filepath.Join(root, cameraProfile)
	if err := os.MkdirAll(filepath.Dir(profilePath), 0755); err != nil {
		t.Fatal(err)
	}
	var devices []any
	for _, name := range []string{"Back Camera", "Front Camera"} {
		devices = append(devices, map[string]any{"uniqueName": name, "MultiStream": map[string]any{"AVCaptureSessionPresets": map[string]any{"Common": map[string]any{}, "Photo": map[string]any{}, "Video": map[string]any{}}}})
	}
	if err := writePlist(profilePath, map[string]any{
		"AVCaptureDevices": devices,
		"AVCaptureDeviceCommonSettings": map[string]any{
			"initialMemoryPoolSizeDistributionsMB": map[string]any{"Default": 100, "RealTime": 200, "WriteCombine": 50},
			"BackgroundBlurSupported":              true,
			"SemanticRenderingVersion":             3,
			"softISPSupported":                     true,
		},
	}); err != nil {
		t.Fatal(err)
	}
	tree := filepath.Join(t.TempDir(), "DeviceTree")
	if err := os.WriteFile(tree, tinyTree(), 0644); err != nil {
		t.Fatal(err)
	}
	if err := installRegistry(root, tree); err != nil {
		t.Fatal(err)
	}
	// Older local IPSW installs retain only the generated registry.
	if err := os.Remove(filepath.Join(root, registryDir, registryTree)); err != nil {
		t.Fatal(err)
	}
	module := filepath.Join(t.TempDir(), "provider")
	caps := filepath.Join(t.TempDir(), "caps.json")
	run := func(payload, inventory string) {
		t.Helper()
		if err := os.WriteFile(module, []byte(payload), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(caps, []byte(inventory), 0644); err != nil {
			t.Fatal(err)
		}
		if err := cameraCmd([]string{root, module, caps}); err != nil {
			t.Fatal(err)
		}
	}
	read := func(path string) []byte {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	original := read(profilePath)
	rear := `{"Back Camera":{"width":4096,"height":3072}}`
	both := `{"Back Camera":{"width":4096,"height":3072},"Front Camera":{"width":3264,"height":2448}}`
	run("first", rear)
	registry := filepath.Join(root, registryDir, registryFile)
	first := read(registry)
	run("first", rear)
	if !bytes.Equal(first, read(registry)) {
		t.Fatal("second boot changed service IDs or duplicated services")
	}
	pref := filepath.Join(root, "private/var/mobile/Library/Preferences/com.apple.camera.plist")
	var defaults struct {
		CAMUserPreferenceCaptureEncodingBehavior                           int
		CAMUserPreferenceDidPerformSpatialOverCaptureHighEfficiencyUpgrade bool
	}
	if _, err := plist.Unmarshal(read(pref), &defaults); err != nil || defaults.CAMUserPreferenceCaptureEncodingBehavior != 1 || !defaults.CAMUserPreferenceDidPerformSpatialOverCaptureHighEfficiencyUpgrade {
		t.Fatalf("first-launch encoding preferences = %+v, error %v", defaults, err)
	}
	if err := writePlist(pref, map[string]any{"CAMUserPreferenceCaptureEncodingBehavior": 2, "other": true}); err != nil {
		t.Fatal(err)
	}
	chosen := read(pref)
	run("updated", both)
	if !bytes.Equal(chosen, read(pref)) {
		t.Fatal("upgrade replaced user preferences")
	}
	if !bytes.Equal(original, read(profilePath+".idroid-original")) {
		t.Fatal("upgrade replaced source profile")
	}
	if string(read(filepath.Join(root, "System/Library/MediaCapture/ISP.mediacapture"))) != "updated" {
		t.Fatal("provider was not upgraded")
	}
	var got map[string]any
	if _, err := plist.Unmarshal(read(profilePath), &got); err != nil {
		t.Fatal(err)
	}
	if len(got["AVCaptureDevices"].([]any)) != 2 {
		t.Fatal("upgrade lost the front camera")
	}
	common := got["AVCaptureDeviceCommonSettings"].(map[string]any)
	pools := common["initialMemoryPoolSizeDistributionsMB"].(map[string]any)
	if pools["RealTime"] != uint64(24) || common["BackgroundBlurSupported"] != false || common["SemanticRenderingVersion"] != uint64(0) {
		t.Fatalf("common camera settings not trimmed: %#v", common)
	}
	for _, class := range []string{"AppleCamera", "AppleM2ScalerCSCDriver"} {
		if !bytes.Contains(first, []byte(class)) {
			t.Fatalf("missing registry class %s", class)
		}
	}
}

func TestCameraUltraWide(t *testing.T) {
	presets := func() map[string]any {
		return map[string]any{"AVCaptureSessionPresets": map[string]any{"Common": map[string]any{}, "Photo": map[string]any{}}}
	}
	profile := func(names ...string) []byte {
		var devices []any
		for _, name := range names {
			devices = append(devices, map[string]any{"uniqueName": name, "MultiStream": presets()})
		}
		b, err := plist.Marshal(map[string]any{"AVCaptureDevices": devices}, plist.BinaryFormat)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	lens := cameraLens{Width: 4080, Height: 3060}
	three := map[string]cameraLens{"Back Camera": lens, "Front Camera": lens, ultraWideCamera: lens}
	out, err := configureCameraProfile(profile("Back Camera", "Back Dual Wide Camera", "Back Ultra Wide Camera", "Front Camera"), three)
	if err != nil {
		t.Fatal(err)
	}
	var got struct{ AVCaptureDevices []map[string]any }
	if _, err := plist.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	streams := map[string]uint64{}
	for _, d := range got.AVCaptureDevices {
		streams[d["uniqueName"].(string)] = d["iDroidStream"].(uint64)
	}
	if len(streams) != 3 || streams["Back Camera"] != 5 || streams["Back Ultra Wide Camera"] != 6 || streams["Front Camera"] != 7 {
		t.Fatalf("streams = %v", streams)
	}
	// A profile without an ultra wide device keeps the other two.
	if out, err = configureCameraProfile(profile("Back Camera", "Front Camera"), three); err != nil {
		t.Fatal(err)
	}
	var two struct{ AVCaptureDevices []map[string]any }
	if _, err := plist.Unmarshal(out, &two); err != nil || len(two.AVCaptureDevices) != 2 {
		t.Fatalf("without the device: %d devices, error %v", len(two.AVCaptureDevices), err)
	}
	for name, want := range map[string]string{"Back SuperWide Camera": ultraWideCamera, "Back Dual Wide Camera": "", "Back Triple Camera": "", "Front Camera": "Front Camera"} {
		if got := profileLensName(name); got != want {
			t.Errorf("profileLensName(%q) = %q, want %q", name, got, want)
		}
	}
}

// D27 on an S24 Ultra: the ultra wide device has no session presets of its own. It takes the
// back camera's names.
func TestCameraUltraWideWithoutPresets(t *testing.T) {
	device := func(name string, presets bool) map[string]any {
		multi := map[string]any{}
		if presets {
			multi["AVCaptureSessionPresets"] = map[string]any{"Common": map[string]any{}, "Photo": map[string]any{}, "High": map[string]any{}}
		}
		return map[string]any{"uniqueName": name, "MultiStream": multi}
	}
	lens := cameraLens{Width: 4080, Height: 3060}
	three := map[string]cameraLens{"Back Camera": lens, "Front Camera": lens, ultraWideCamera: lens}
	build := func(devices ...any) []map[string]any {
		b, err := plist.Marshal(map[string]any{"AVCaptureDevices": devices}, plist.BinaryFormat)
		if err != nil {
			t.Fatal(err)
		}
		out, err := configureCameraProfile(b, three)
		if err != nil {
			t.Fatal(err)
		}
		var got struct{ AVCaptureDevices []map[string]any }
		if _, err := plist.Unmarshal(out, &got); err != nil {
			t.Fatal(err)
		}
		return got.AVCaptureDevices
	}
	got := build(device("Back Camera", true), device("Back Ultra Wide Camera", false), device("Front Camera", true))
	if len(got) != 3 {
		t.Fatalf("%d devices, want 3", len(got))
	}
	for _, d := range got {
		if d["uniqueName"] != "Back Ultra Wide Camera" {
			continue
		}
		presets := d["MultiStream"].(map[string]any)["AVCaptureSessionPresets"].(map[string]any)
		if _, ok := presets["Photo"]; !ok || len(presets) != 3 {
			t.Fatalf("ultra wide presets = %v", presets)
		}
	}
}
