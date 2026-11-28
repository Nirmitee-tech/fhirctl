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
		out.CTime = time.Unix(int64(st.Ctim.Sec), int64(st.Ctim.Nsec))
	}
}

func getxattr(path, name string) ([]byte, error) {
	buf := make([]byte, 4096)
	n, err := syscall.Getxattr(path, name, buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}
