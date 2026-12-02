//go:build linux

package discovery

import (
	"os"
	"syscall"
)

// fileOwner returns the numeric owner of a file. The container image is
// Linux-only; other platforms use the generic fallback.
func fileOwner(info os.FileInfo) (uid, gid int, ok bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return int(st.Uid), int(st.Gid), true
}
