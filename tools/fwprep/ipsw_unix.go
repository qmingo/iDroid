// SPDX-License-Identifier: GPL-3.0-or-later

//go:build linux || android

package main

import (
	"fmt"
	"net"
	"os"
	"syscall"
)

// recvIPSWFile connects to the abstract-namespace Unix socket served by the Android app
// and receives the open IPSW file descriptor via SCM_RIGHTS.
func recvIPSWFile(sockName string) (*os.File, error) {
	addr := &net.UnixAddr{Name: "@" + sockName, Net: "unix"}
	conn, err := net.DialUnix("unix", nil, addr)
	if err != nil {
		return nil, fmt.Errorf("connect ipsw socket: %w", err)
	}
	defer conn.Close()

	buf := make([]byte, 1)
	oob := make([]byte, syscall.CmsgSpace(4))
	_, oobn, _, _, err := conn.ReadMsgUnix(buf, oob)
	if err != nil {
		return nil, fmt.Errorf("receive ipsw fd: %w", err)
	}
	msgs, err := syscall.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return nil, fmt.Errorf("parse ipsw fd message: %w", err)
	}
	for _, m := range msgs {
		fds, err := syscall.ParseUnixRights(&m)
		if err != nil {
			return nil, fmt.Errorf("parse ipsw rights: %w", err)
		}
		if len(fds) > 0 {
			for _, extra := range fds[1:] {
				_ = syscall.Close(extra)
			}
			return os.NewFile(uintptr(fds[0]), "ipsw"), nil
		}
	}
	return nil, fmt.Errorf("no file descriptor received from app")
}
