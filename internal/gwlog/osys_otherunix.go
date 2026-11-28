//go:build !windows && !darwin && !linux

package gwlog

import "net"

// PeerUID is not built for this OS, so the writer refuses every connection.
func (RealOS) PeerUID(net.Conn) (int, error) { return -1, ErrUnsupported }

func appendOnly(string) (bool, error) { return false, ErrUnsupported }
