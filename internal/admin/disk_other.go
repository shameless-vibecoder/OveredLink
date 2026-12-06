// SPDX-License-Identifier: MIT
//go:build !linux && !darwin && !freebsd && !openbsd && !netbsd

package admin

type DiskInfo struct {
	Path      string `json:"path"`
	TotalMB   uint64 `json:"total_mb"`
	FreeMB    uint64 `json:"free_mb"`
	UsedPct   int    `json:"used_pct"`
	Available bool   `json:"available"`
}

func queryDiskInfo(path string) DiskInfo {
	return DiskInfo{Path: path}
}
