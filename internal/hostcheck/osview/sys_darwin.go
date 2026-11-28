package osview

import (
	"io/fs"
	"syscall"
	"time"
)

func fillSys(fi fs.FileInfo, out *FileInfo) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		out.UID, out.GID = int(st.Uid), int(st.Gid)
		out.Nlink, out.Inode = uint64(st.Nlink), st.Ino
		out.CTime = time.Unix(st.Ctimespec.Sec, st.Ctimespec.Nsec)
	}
}

// getxattr is not used on macOS: ACLs are read with /bin/ls -led.
func getxattr(string, string) ([]byte, error) { return nil, syscall.ENOTSUP }
