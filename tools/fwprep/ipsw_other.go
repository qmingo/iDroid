// SPDX-License-Identifier: GPL-3.0-or-later

//go:build !linux && !android

package main

import (
	"fmt"
	"os"
)

func recvIPSWFile(sockName string) (*os.File, error) {
	return nil, fmt.Errorf("-ipsw-sock is only supported on Linux/Android")
}
