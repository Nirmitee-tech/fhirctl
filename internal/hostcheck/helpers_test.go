package hostcheck

import (
	"crypto/x509"
	"io/fs"
	"os"
	"strconv"
	"testing"

	"github.com/Nirmitee-tech/fhirctl/internal/hostcheck/osview"
)

var osReadFile = os.ReadFile

func itoa(i int) string { return strconv.Itoa(i) }

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func firstCertDER(der []byte) (*x509.Certificate, error) { return x509.ParseCertificate(der) }

func osviewfakeFile(mode fs.FileMode, uid, gid int) osview.FileInfo {
	return osview.FileInfo{Mode: mode, UID: uid, GID: gid, Nlink: 1, Inode: 9}
}
