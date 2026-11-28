//go:build !linux && !darwin

package launch

import "net"

// On other platforms (Windows among them) the gateway refuses to start, so
// this implementation only returns ErrUnsupported.
type realOS struct{}

// RealOS returns the operating system implementation.
func RealOS() OS { return realOS{} }

func (realOS) Getuid() int                                 { return -1 }
func (realOS) Geteuid() int                                { return -1 }
func (realOS) Getenv(string) (string, bool)                { return "", false }
func (realOS) Username(int) (string, error)                { return "", ErrUnsupported }
func (realOS) Dial(string) (net.Conn, error)               { return nil, ErrUnsupported }
func (realOS) Listen(string, uint32) (net.Listener, error) { return nil, ErrUnsupported }
func (realOS) PeerUID(net.Conn) (int, error)               { return -1, ErrUnsupported }
func (realOS) Chdir(string) error                          { return ErrUnsupported }
func (realOS) NoCoreDumps() error                          { return ErrUnsupported }
