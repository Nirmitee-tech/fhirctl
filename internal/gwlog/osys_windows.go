//go:build windows

package gwlog

import "net"

// RealOS on Windows refuses everything: the gateway does not run on Windows.
type RealOS struct{}

// PeerUID is not available on Windows.
func (RealOS) PeerUID(net.Conn) (int, error) { return -1, ErrUnsupported }

// Getuid has no meaning on Windows.
func (RealOS) Getuid() int { return -1 }

// Stat is not available on Windows.
func (RealOS) Stat(string) (FileInfo, error) { return FileInfo{}, ErrUnsupported }

// Lock is not available on Windows.
func (RealOS) Lock(string) (func() error, error) { return nil, ErrUnsupported }
