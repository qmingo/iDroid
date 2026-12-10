// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"archive/zip"
	"fmt"
	"io"
	"os"
)

const (
	ipswDeviceTreePath = "Firmware/all_flash/" + deviceTree
	systemImageSize    = uint64(8388608000)
	cryptexImageSize   = uint64(2415919104)
)

// ipswSource reads the three firmware members directly out of a local IPSW (ZIP64)
// without copying them to disk first.
type ipswSource struct {
	file    *os.File
	system  *zip.File
	cryptex *zip.File
	dtree   *zip.File
}

func openIPSWPath(path string) (*ipswSource, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	s, err := openIPSWFile(f)
	if err != nil {
		f.Close()
		return nil, err
	}
	return s, nil
}

func openIPSWSock(sockName string) (*ipswSource, error) {
	f, err := recvIPSWFile(sockName)
	if err != nil {
		return nil, err
	}
	s, err := openIPSWFile(f)
	if err != nil {
		f.Close()
		return nil, err
	}
	return s, nil
}

func openIPSWFile(f *os.File) (*ipswSource, error) {
	return openIPSWFileExpected(f, systemImageSize, cryptexImageSize)
}

func openIPSWFileExpected(f *os.File, wantSysSize, wantCrySize uint64) (*ipswSource, error) {
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat ipsw: %w", err)
	}
	if info.Size() <= 0 {
		return nil, fmt.Errorf("selected file is empty")
	}
	zr, err := zip.NewReader(f, info.Size())
	if err != nil {
		return nil, fmt.Errorf("not a valid IPSW (ZIP archive): %w", err)
	}
	s := &ipswSource{file: f}
	for _, entry := range zr.File {
		switch entry.Name {
		case systemImage:
			s.system = entry
		case cryptexImage:
			s.cryptex = entry
		case ipswDeviceTreePath:
			s.dtree = entry
		}
	}
	if s.system == nil || s.cryptex == nil || s.dtree == nil {
		return nil, fmt.Errorf("wrong IPSW: expected iOS 27.2.1 (24B156) for iPhone14,7")
	}
	if s.system.Method != zip.Store || s.system.UncompressedSize64 != wantSysSize {
		return nil, fmt.Errorf("unexpected system image in IPSW (method %d, size %d)", s.system.Method, s.system.UncompressedSize64)
	}
	if s.cryptex.Method != zip.Store || s.cryptex.UncompressedSize64 != wantCrySize {
		return nil, fmt.Errorf("unexpected cryptex image in IPSW (method %d, size %d)", s.cryptex.Method, s.cryptex.UncompressedSize64)
	}
	return s, nil
}

func (s *ipswSource) openImage(entry *zip.File, keyFile string) (*image, error) {
	off, err := entry.DataOffset()
	if err != nil {
		return nil, fmt.Errorf("%s: data offset: %w", entry.Name, err)
	}
	sr := io.NewSectionReader(s.file, off, int64(entry.UncompressedSize64))
	return openImageReader(entry.Name, sr, int64(entry.UncompressedSize64), keyFile, nil)
}

func (s *ipswSource) readDeviceTree() ([]byte, error) {
	rc, err := s.dtree.Open()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", s.dtree.Name, err)
	}
	defer rc.Close()
	return io.ReadAll(rc)
}

func (s *ipswSource) Close() error {
	return s.file.Close()
}
