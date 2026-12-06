// SPDX-License-Identifier: MIT
//go:build linux || darwin || freebsd || openbsd || netbsd

package admin

import "syscall"

type DiskInfo struct {
	Path      string `json:"path"`
	TotalMB   uint64 `json:"total_mb"`
	FreeMB    uint64 `json:"free_mb"`
	UsedPct   int    `json:"used_pct"`
	Available bool   `json:"available"`
}

func queryDiskInfo(path string) DiskInfo {
	if path == "" {
		path = "."
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil || st.Blocks == 0 {
		return DiskInfo{Path: path}
	}
	bsize := uint64(st.Bsize)
	total := (st.Blocks * bsize) >> 20
	free := (st.Bavail * bsize) >> 20
	usedPct := 0
	if total > 0 {
		usedPct = int(((total - free) * 100) / total)
	}
	return DiskInfo{
		Path:      path,
		TotalMB:   total,
		FreeMB:    free,
		UsedPct:   usedPct,
		Available: true,
	}
}
