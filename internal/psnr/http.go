// SPDX-License-Identifier: MIT
package psnr

import (
	"compress/gzip"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/shameless-vibecoder/OveredLink/internal/worldcore"
	"github.com/shameless-vibecoder/OveredLink/web"
)

type location struct {
	Region string  `json:"region"`
	Lat    float64 `json:"lat"`
	Lon    float64 `json:"lon"`
}
type geoBlock struct {
	start, end uint32
	locIdx     uint32
}

func addrToU32(a netip.Addr) uint32 {
	b := a.As4()
	return be.Uint32(b[:])
}

func loadGeo(path string) ([]geoBlock, []location, bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, false, err
	}
	defer f.Close()
	var src io.Reader = f
	if strings.HasSuffix(strings.ToLower(path), ".gz") {
		gz, err := gzip.NewReader(f)
		if err != nil {
			return nil, nil, false, err
		}
		defer gz.Close()
		src = gz
	}
	r := csv.NewReader(io.LimitReader(src, 256<<20))
	r.FieldsPerRecord = -1
	r.ReuseRecord = true
	var out []geoBlock
	var locs []location
	locIndex := make(map[location]uint32)
	for {
		row, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, nil, false, err
		}
		if len(row) == 0 || strings.HasPrefix(row[0], "#") {
			continue
		}
		if row[0] == "cidr" || row[0] == "start" {
			continue
		}
		var start, end uint32
		var region, lat, lon string
		if len(row) == 4 {
			prefix, err := netip.ParsePrefix(strings.TrimSpace(row[0]))
			if err != nil || !prefix.Addr().Is4() {
				return nil, nil, false, errors.New("CIDR")
			}
			prefix = prefix.Masked()
			start = addrToU32(prefix.Addr())
			bits := 32 - prefix.Bits()
			end = start | uint32((uint64(1)<<bits)-1)
			region, lat, lon = row[1], row[2], row[3]
		} else if len(row) == 5 {
			sa, err := netip.ParseAddr(strings.TrimSpace(row[0]))
			if err != nil {
				return nil, nil, false, err
			}
			ea, err := netip.ParseAddr(strings.TrimSpace(row[1]))
			if err != nil || !sa.Is4() || !ea.Is4() || sa.Compare(ea) > 0 {
				return nil, nil, false, errors.New("range")
			}
			start, end = addrToU32(sa), addrToU32(ea)
			region, lat, lon = row[2], row[3], row[4]
		} else {
			return nil, nil, false, errors.New("columns")
		}
		la, e1 := strconv.ParseFloat(strings.TrimSpace(lat), 64)
		lo, e2 := strconv.ParseFloat(strings.TrimSpace(lon), 64)
		if e1 != nil || e2 != nil || math.IsNaN(la) || math.IsNaN(lo) || math.IsInf(la, 0) || math.IsInf(lo, 0) || math.Abs(la) > 90 || math.Abs(lo) > 180 || len(region) > 64 {
			return nil, nil, false, errors.New("coordinates")
		}
		loc := location{strings.TrimSpace(region), math.Round(la/2) * 2, math.Round(lo/2) * 2}
		idx, ok := locIndex[loc]
		if !ok {
			idx = uint32(len(locs))
			locIndex[loc] = idx
			locs = append(locs, loc)
		}
		out = append(out, geoBlock{start: start, end: end, locIdx: idx})
		if len(out) > 4000000 {
			return nil, nil, false, errors.New("row limit")
		}
	}
	out = slices.Clip(out)
	locs = slices.Clip(locs)
	// Check if ranges are sorted and disjoint so locate() can use O(log N) binary search.
	// If unsorted, sort a copy only if the sorted order is strictly disjoint (preserving
	// first-match precedence for custom overlapping CSVs with fallback 0.0.0.0/0 rows).
	disjoint := true
	sorted := true
	for i := 1; i < len(out); i++ {
		if out[i].start < out[i-1].start {
			sorted = false
			break
		}
		if out[i].start <= out[i-1].end {
			disjoint = false
		}
	}
	if !sorted && len(out) > 1 {
		ordered := make([]geoBlock, len(out))
		copy(ordered, out)
		sort.Slice(ordered, func(i, j int) bool {
			if ordered[i].start != ordered[j].start {
				return ordered[i].start < ordered[j].start
			}
			return ordered[i].end < ordered[j].end
		})
		disjoint = true
		for i := 1; i < len(ordered); i++ {
			if ordered[i].start <= ordered[i-1].end {
				disjoint = false
				break
			}
		}
		if disjoint {
			out = ordered
		}
	}
	return out, locs, disjoint, nil
}
func (s *Server) locate(ip net.IP) location {
	ip4 := ip.To4()
	if ip4 != nil && len(s.geo) > 0 {
		v := be.Uint32(ip4)
		if s.geoDisjoint {
			i := sort.Search(len(s.geo), func(i int) bool { return s.geo[i].end >= v })
			if i < len(s.geo) && v >= s.geo[i].start && v <= s.geo[i].end {
				return s.geoLocs[s.geo[i].locIdx]
			}
		} else {
			for _, b := range s.geo {
				if v >= b.start && v <= b.end {
					return s.geoLocs[b.locIdx]
				}
			}
		}
	}
	return location{Region: "Relay Region", Lat: 0, Lon: 0}
}

type roomStatus struct {
	ID              uint64 `json:"id"`
	Title           string `json:"title,omitempty"`
	Owner           string `json:"owner"`
	Players         int    `json:"players"`
	MaxPlayers      byte   `json:"max_players"`
	Flags           uint32 `json:"flags"`
	Competitive     bool   `json:"competitive,omitempty"`
	CompetitiveTier string `json:"competitive_tier,omitempty"`
}
type rpcnStats struct {
	Online       bool `json:"online"`
	OnlinePilots int  `json:"online_pilots"`
}
type stats struct {
	ServerName            string       `json:"server_name"`
	Version               string       `json:"version"`
	RelayOnly             bool         `json:"relay_only"`
	Unranked              bool         `json:"unranked,omitempty"`
	Independent           bool         `json:"independent,omitempty"`
	UptimeSec             int64        `json:"uptime_sec"`
	OnlinePilots          int          `json:"online_pilots"`
	OpenRooms             int          `json:"open_rooms"`
	ActiveMatches         int          `json:"active_matches"`
	Rooms                 []roomStatus `json:"rooms"`
	LeaderboardsCount     int          `json:"leaderboards_count"`
	OVRLPacketsRelayed    uint64       `json:"ovrl_packets_relayed"`
	OVRLRateDrops         uint64       `json:"ovrl_rate_drops"`
	PSNRUDPPacketsRelayed uint64       `json:"psnr_udp_packets_relayed"`
	PSNRUDPRateDrops      uint64       `json:"psnr_udp_rate_drops"`
	RPCN                  *rpcnStats   `json:"rpcn,omitempty"`
	World                 any          `json:"world,omitempty"`
}
type regionStatusV1 struct {
	location
	Pilots    int `json:"pilots"`
	OpenRooms int `json:"open_rooms"`
	InMatch   int `json:"in_match"`
}
type mapStatusV1 struct {
	UpdatedUnix int64            `json:"updated_unix"`
	TotalPilots int              `json:"total_pilots"`
	OpenRooms   int              `json:"open_rooms"`
	InMatch     int              `json:"in_match"`
	Regions     []regionStatusV1 `json:"regions"`
}
type regionStatusV2 struct {
	location
	Pilots         int `json:"pilots"`
	OveredPilots   int `json:"overed_pilots"`
	UnrankedPilots int `json:"unranked_pilots"`
	OpenRooms      int `json:"open_rooms"`
	InMatch        int `json:"in_match"`
}
type mapStatusV2 struct {
	UpdatedUnix    int64            `json:"updated_unix"`
	TotalPilots    int              `json:"total_pilots"`
	OveredPilots   int              `json:"overed_pilots"`
	UnrankedPilots int              `json:"unranked_pilots"`
	OpenRooms      int              `json:"open_rooms"`
	InMatch        int              `json:"in_match"`
	Regions        []regionStatusV2 `json:"regions"`
}
type regionStatus struct {
	location
	Pilots            int `json:"pilots"`
	OveredPilots      int `json:"overed_pilots"`
	UnrankedPilots    int `json:"unranked_pilots"`
	IndependentPilots int `json:"independent_pilots"`
	ACVPilots         int `json:"acv_pilots,omitempty"`
	ACVDPilots        int `json:"acvd_pilots,omitempty"`
	OveredACVPilots   int `json:"overed_acv_pilots,omitempty"`
	OveredACVDPilots  int `json:"overed_acvd_pilots,omitempty"`
	OpenRooms         int `json:"open_rooms"`
	InMatch           int `json:"in_match"`
}
type mapStatus struct {
	UpdatedUnix       int64          `json:"updated_unix"`
	TotalPilots       int            `json:"total_pilots"`
	OveredPilots      int            `json:"overed_pilots"`
	UnrankedPilots    int            `json:"unranked_pilots"`
	IndependentPilots int            `json:"independent_pilots"`
	OpenRooms         int            `json:"open_rooms"`
	InMatch           int            `json:"in_match"`
	Regions           []regionStatus `json:"regions"`
}

func (m mapStatus) toV2() mapStatusV2 {
	v2 := mapStatusV2{
		UpdatedUnix:    m.UpdatedUnix,
		TotalPilots:    m.TotalPilots,
		OveredPilots:   m.OveredPilots,
		UnrankedPilots: m.UnrankedPilots,
		OpenRooms:      m.OpenRooms,
		InMatch:        m.InMatch,
		Regions:        make([]regionStatusV2, len(m.Regions)),
	}
	for i, r := range m.Regions {
		v2.Regions[i] = regionStatusV2{
			location:       r.location,
			Pilots:         r.Pilots,
			OveredPilots:   r.OveredPilots,
			UnrankedPilots: r.UnrankedPilots,
			OpenRooms:      r.OpenRooms,
			InMatch:        r.InMatch,
		}
	}
	return v2
}

func (m mapStatus) toV1() mapStatusV1 {
	v1 := mapStatusV1{
		UpdatedUnix: m.UpdatedUnix,
		TotalPilots: m.TotalPilots,
		OpenRooms:   m.OpenRooms,
		InMatch:     m.InMatch,
		Regions:     make([]regionStatusV1, len(m.Regions)),
	}
	for i, r := range m.Regions {
		v1.Regions[i] = regionStatusV1{
			location:  r.location,
			Pilots:    r.Pilots,
			OpenRooms: r.OpenRooms,
			InMatch:   r.InMatch,
		}
	}
	return v1
}

var rpcnHTTPClient = &http.Client{Timeout: 1200 * time.Millisecond}

func (s *Server) fetchRPCNStats() *rpcnStats {
	if s.cfg.RPCNStatsURL == "" {
		return nil
	}
	// Hold rpcnMu across refresh so concurrent cache misses don't stampede loopback RPCN.
	s.rpcnMu.Lock()
	defer s.rpcnMu.Unlock()
	if s.rpcnCached != nil && time.Since(s.rpcnCachedAt) < 5*time.Second {
		cp := *s.rpcnCached
		return &cp
	}

	res := &rpcnStats{Online: false, OnlinePilots: 0}
	resp, err := rpcnHTTPClient.Get(s.cfg.RPCNStatsURL)
	if err == nil {
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			var payload struct {
				NumUsers int `json:"num_users"`
			}
			if json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&payload) == nil {
				res.Online = true
				if payload.NumUsers > 0 {
					res.OnlinePilots = payload.NumUsers
				}
			}
		}
	}

	s.rpcnCached = res
	s.rpcnCachedAt = time.Now()
	cp := *res
	return &cp
}

// fetchRPCNPeers reads live connected OVERED peer IPs from loopback-only rpcn StatServer
// so they can be folded into coarse 2-degree RAM buckets on /api/map without ever logging IPs.
func (s *Server) fetchRPCNPeers() []net.IP {
	if s.cfg.RPCNPeersURL == "" {
		return nil
	}
	s.rpcnMu.Lock()
	defer s.rpcnMu.Unlock()
	if time.Since(s.rpcnPeersAt) < 5*time.Second {
		out := make([]net.IP, len(s.rpcnPeersCached))
		copy(out, s.rpcnPeersCached)
		return out
	}

	var ips []net.IP
	resp, err := rpcnHTTPClient.Get(s.cfg.RPCNPeersURL)
	if err == nil {
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			var payload struct {
				Peers []string `json:"peers"`
			}
			if json.NewDecoder(io.LimitReader(resp.Body, 256*1024)).Decode(&payload) == nil {
				for _, raw := range payload.Peers {
					if len(ips) >= 4096 {
						break
					}
					if ip := net.ParseIP(strings.TrimSpace(raw)); ip != nil {
						ips = append(ips, ip)
					}
				}
			}
		}
	}
	s.rpcnPeersCached = ips
	s.rpcnPeersAt = time.Now()
	out := make([]net.IP, len(ips))
	copy(out, ips)
	return out
}

func (s *Server) allowHTTP(k [32]byte) bool {
	s.httpMu.Lock()
	defer s.httpMu.Unlock()
	now := time.Now()
	b := s.httpLimits[k]
	if b == nil {
		if len(s.httpLimits) >= 4096 {
			var oldestKey [32]byte
			var oldestAt time.Time
			hasOldest := false
			for key, v := range s.httpLimits {
				if now.Sub(v.at) > time.Minute {
					delete(s.httpLimits, key)
					continue
				}
				if !hasOldest || v.at.Before(oldestAt) {
					oldestKey = key
					oldestAt = v.at
					hasOldest = true
				}
			}
			// Never fail closed on HTTP limit table saturation: evict oldest entry.
			if len(s.httpLimits) >= 4096 && hasOldest {
				delete(s.httpLimits, oldestKey)
			}
		}
		b = &bucket{at: now}
		s.httpLimits[k] = b
	}
	if now.Sub(b.at) >= time.Second {
		b.at = now
		b.req = 0
	}
	if b.req >= s.cfg.RequestsPerSecond {
		return false
	}
	b.req++
	return true
}

func (s *Server) resolveRequestWorld(r *http.Request) (title string, hooks WorldEndpointHooks, hasHooks bool, ok bool) {
	rawTitle := ""
	if r != nil && r.URL != nil {
		rawTitle = r.URL.Query().Get("title")
	}
	norm, valid := worldcore.NormalizeTitle(rawTitle)
	if !valid {
		return "", WorldEndpointHooks{}, false, false
	}
	if norm == "" {
		host := ""
		if r != nil {
			host = r.Host
		}
		norm = worldcore.TitleFromHost(host)
	}
	h, exists := s.cfg.Worlds[norm]
	return norm, h, exists, true
}

func (s *Server) snapshotStats() stats {
	return s.snapshotStatsForTitle(worldcore.TitleACV)
}

func (s *Server) snapshotStatsForTitle(title string) stats {
	var st stats
	func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		lbCount := len(s.scores)
		if s.cfg.Unranked {
			lbCount = 0
		}
		st = stats{
			ServerName:            s.cfg.Name,
			Version:               "1.1.0",
			RelayOnly:             s.cfg.RelayOnly,
			Unranked:              s.cfg.Unranked,
			Independent:           s.cfg.Unranked,
			UptimeSec:             int64(time.Since(s.start).Seconds()),
			OnlinePilots:          len(s.users),
			Rooms:                 make([]roomStatus, 0),
			LeaderboardsCount:     lbCount,
			OVRLPacketsRelayed:    s.ovrlPacketsRelayed.Load(),
			OVRLRateDrops:         s.ovrlRateDrops.Load(),
			PSNRUDPPacketsRelayed: s.psnrUDPPacketsRelayed.Load(),
			PSNRUDPRateDrops:      s.psnrUDPRateDrops.Load(),
		}
		for _, r := range s.rooms {
			ownerName := ""
			if owner := r.members[r.owner]; owner != nil {
				ownerName = owner.name
			}
			rs := roomStatus{ID: r.id, Title: r.title, Owner: ownerName, Players: len(r.members), MaxPlayers: r.max, Flags: r.flags}
			if r.ruleset != nil {
				rs.Competitive = true
				rs.CompetitiveTier = r.ruleset.FPSTierLabel()
			}
			st.Rooms = append(st.Rooms, rs)
			if s.cfg.MatchFlag != 0 && r.flags&s.cfg.MatchFlag != 0 {
				st.ActiveMatches++
			} else if len(r.members) < int(r.max) {
				st.OpenRooms++
			}
		}
		sort.Slice(st.Rooms, func(i, j int) bool { return st.Rooms[i].ID < st.Rooms[j].ID })
	}()
	st.RPCN = s.fetchRPCNStats()
	if hooks, ok := s.cfg.Worlds[title]; ok && hooks.StatusFn != nil {
		st.World = hooks.StatusFn()
	}
	return st
}

func isACVDTitleString(title string) bool {
	low := strings.ToLower(strings.TrimSpace(title))
	if low == "" {
		return false
	}
	return low == "vd" ||
		strings.Contains(low, "31194") ||
		strings.Contains(low, "npwr04749") ||
		strings.Contains(low, "npub31245") ||
		strings.Contains(low, "npeb01440") ||
		strings.Contains(low, "npjb00370") ||
		strings.Contains(low, "01898") ||
		strings.Contains(low, "61014") ||
		strings.Contains(low, "04591") ||
		strings.Contains(low, "acvd") ||
		strings.Contains(low, "verdict")
}

func (s *Server) snapshotMap() mapStatus {
	overedPeers := s.fetchRPCNPeers()
	// RPCN reports addresses only. Use recent relay registrations for game
	// counts only when the address totals agree. Never add relay users twice.
	type titleCounts struct{ peers, acv, acvd int }
	counts := make(map[netip.Addr]*titleCounts)
	for _, ip := range overedPeers {
		addr, _ := netip.AddrFromSlice(ip)
		key := addr.Unmap()
		if counts[key] == nil {
			counts[key] = &titleCounts{}
		}
		counts[key].peers++
	}
	if s.ovrl != nil && len(counts) > 0 {
		s.ovrl.mu.Lock()
		for _, ses := range s.ovrl.sessions {
			if ses.udp == nil || time.Since(ses.lastSeen) > 2*ovrlSweepInterval {
				continue
			}
			if c := counts[ses.udp.AddrPort().Addr().Unmap()]; c != nil {
				switch ses.comID {
				case "NPWR03050_00":
					c.acv++
				case "NPWR04749_00":
					c.acvd++
				}
			}
		}
		s.ovrl.mu.Unlock()
	}
	s.mu.Lock()
	mp := mapStatus{UpdatedUnix: time.Now().Unix(), UnrankedPilots: len(s.users), IndependentPilots: len(s.users), OveredPilots: len(overedPeers), TotalPilots: len(s.users) + len(overedPeers), Regions: make([]regionStatus, 0)}
	regions := make(map[location]*regionStatus)
	matches := make(map[uint32]bool)
	for _, c := range s.users {
		if regions[c.region] == nil {
			regions[c.region] = &regionStatus{location: c.region}
		}
		regions[c.region].Pilots++
		regions[c.region].UnrankedPilots++
		regions[c.region].IndependentPilots++
		switch strings.ToUpper(strings.TrimSpace(c.title)) {
		case "NPWR03050_00", "BLUS30516", "BLES01440", "BLJS10150", "ACV", "V":
			regions[c.region].ACVPilots++
		default:
			if isACVDTitleString(c.title) {
				regions[c.region].ACVDPilots++
			}
		}
	}
	for _, r := range s.rooms {
		owner := r.members[r.owner]
		if s.cfg.MatchFlag != 0 && r.flags&s.cfg.MatchFlag != 0 {
			for _, c := range r.members {
				if c != nil && !matches[c.id] {
					if reg := regions[c.region]; reg != nil {
						reg.InMatch++
					}
					matches[c.id] = true
				}
			}
		} else if len(r.members) < int(r.max) {
			mp.OpenRooms++
			if owner != nil {
				if reg := regions[owner.region]; reg != nil {
					reg.OpenRooms++
				}
			}
		}
	}
	mp.InMatch = len(matches)
	s.mu.Unlock()

	for addr, c := range counts {
		loc := s.locate(addr.AsSlice())
		if regions[loc] == nil {
			regions[loc] = &regionStatus{location: loc}
		}
		reg := regions[loc]
		reg.Pilots += c.peers
		reg.OveredPilots += c.peers
		if c.acv+c.acvd == c.peers {
			reg.OveredACVPilots += c.acv
			reg.OveredACVDPilots += c.acvd
			reg.ACVPilots += c.acv
			reg.ACVDPilots += c.acvd
		}
	}
	for _, v := range regions {
		mp.Regions = append(mp.Regions, *v)
	}
	sort.Slice(mp.Regions, func(i, j int) bool {
		if mp.Regions[i].Pilots != mp.Regions[j].Pilots {
			return mp.Regions[i].Pilots > mp.Regions[j].Pilots
		}
		if mp.Regions[i].Region != mp.Regions[j].Region {
			return mp.Regions[i].Region < mp.Regions[j].Region
		}
		if mp.Regions[i].Lat != mp.Regions[j].Lat {
			return mp.Regions[i].Lat < mp.Regions[j].Lat
		}
		return mp.Regions[i].Lon < mp.Regions[j].Lon
	})
	return mp
}
func (s *Server) snapshot() (stats, mapStatus) {
	return s.snapshotStats(), s.snapshotMap()
}

// BuildRPCS3WorldPatch generates a clean-room RPCS3 v1.2 Game Patch YAML for
// Armored Core V (BLUS30516 v01.03, PPU-0754b81a4ba2f4d0cc1ee0f9165284846ad445d3)
// targeting the given Gate hostname (<= 25 ASCII chars, fitting the 56-byte UTF-16BE
// ACVGameServer.IP slot at 0x01926178) and port (1..65535, placed in the 48-byte
// unused ACVGameServer.UseDummy slot at 0x01926218 so 0x019261D8 stays "50011"
// and Network.EnvironmentID remains 50011 for crossplay with OveredV & retail PS3).
func BuildRPCS3WorldPatch(host string, port uint16) (string, bool) {
	host = strings.TrimSpace(host)
	if len(host) == 0 || len(host) > 25 || port == 0 {
		return "", false
	}
	if host[0] == '-' || host[len(host)-1] == '-' || host[0] == '.' || host[len(host)-1] == '.' || strings.Contains(host, "..") {
		return "", false
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '.' || c == '-'
		if !ok {
			return "", false
		}
	}
	portStr := strconv.Itoa(int(port))
	if len(portStr) > 5 {
		return "", false
	}

	writeUTF16BE := func(b *strings.Builder, baseAddr uint32, s string) {
		// Encode ASCII string + NUL terminator as UTF-16BE padded to 4-byte be32 chunks.
		raw := make([]byte, 0, (len(s)+1)*2+2)
		for i := 0; i < len(s); i++ {
			raw = append(raw, 0, s[i])
		}
		raw = append(raw, 0, 0)
		for len(raw)%4 != 0 {
			raw = append(raw, 0)
		}
		for i := 0; i < len(raw); i += 4 {
			w := uint32(raw[i])<<24 | uint32(raw[i+1])<<16 | uint32(raw[i+2])<<8 | uint32(raw[i+3])
			fmt.Fprintf(b, "      - [ be32, 0x%08x, 0x%08x ]\n", baseAddr+uint32(i), w)
		}
	}

	var b strings.Builder
	b.WriteString("Version: 1.2\n\n")
	b.WriteString("PPU-0754b81a4ba2f4d0cc1ee0f9165284846ad445d3:\n")
	fmt.Fprintf(&b, "  \"OveredLink World Mode (%s:%d)\":\n", host, port)
	b.WriteString("    Games:\n")
	b.WriteString("      \"Armored Core V\":\n")
	b.WriteString("        BLUS30516: [ 01.03 ]\n")
	b.WriteString("    Author: OveredLink\n")
	fmt.Fprintf(&b, "    Notes: \"Re-enables Armored Core V v01.03 World Mode (S+0x98=1), skips disc sys_ps3_network.properties overlay, and redirects ACVSV Gate to %s:%d. Also replace PS3_GAME/USRDIR/system/publickey.pem with publickey.pem from /api/world/pubkey (back up original first).\"\n", host, port)
	b.WriteString("    Patch Version: 1.3\n")
	b.WriteString("    Patch:\n")
	b.WriteString("      # Re-enable v01.03 World Mode gate flag (S+0x98 = 1)\n")
	b.WriteString("      - [ be32, 0x0097f5f0, 0x90030098 ]\n")
	b.WriteString("      - [ be32, 0x0097f724, 0x913d0098 ]\n")
	b.WriteString("      # Skip retail disc sys_ps3_network.properties overlay in func_0024D960 (bl -> nop)\n")
	b.WriteString("      # so the patched EBOOT defaults below take effect without editing disc .properties files.\n")
	b.WriteString("      - [ be32, 0x0024ea0c, 0x60000000 ]\n")
	b.WriteString("      # Point ACVGameServer.Port value load (0x0024ed54: mr r4, r26 -> lwz r4, -0x7D0C(r2))\n")
	b.WriteString("      # to the unused ACVGameServer.UseDummy string slot (0x01926218) so 0x019261d8 stays\n")
	b.WriteString("      # \"50011\" and Network.EnvironmentID (0x0024ede8) remains retail v01.03 value 50011\n")
	b.WriteString("      # (required for Matching2 room attr 0x4F crossplay with OveredV & unpatched RPCS3/PS3).\n")
	b.WriteString("      - [ be32, 0x0024ed54, 0x808282f4 ]\n")
	b.WriteString("      # Skip dead ACVGameServer.UseDummy property insert in func_0024D960 (bl -> nop).\n")
	b.WriteString("      - [ be32, 0x0024ee5c, 0x60000000 ]\n")
	fmt.Fprintf(&b, "      # Redirect default ACVGameServer.IP (UTF-16BE, 56B slot) -> %q\n", host)
	writeUTF16BE(&b, 0x01926178, host)
	fmt.Fprintf(&b, "      # Redirect default ACVGameServer.Port (UTF-16BE, 48B slot at 0x01926218) -> %q\n", portStr)
	writeUTF16BE(&b, 0x01926218, portStr)
	return b.String(), true
}

func validPilotName(s string) bool {
	if len(s) < 3 || len(s) > 16 {
		return false
	}
	c0 := s[0]
	if !((c0 >= 'a' && c0 <= 'z') || (c0 >= 'A' && c0 <= 'Z')) {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

const (
	DefaultClientReleaseAPI  = "https://api.github.com/repos/shameless-vibecoder/OveredV/releases/latest"
	defaultClientReleaseTag  = "v0.9.18-beta"
	defaultClientReleaseURL  = "https://github.com/shameless-vibecoder/OveredV/releases/latest"
	clientReleaseURLPrefix   = "https://github.com/shameless-vibecoder/OveredV/releases/tag/"
	clientReleaseAssetPrefix = "https://github.com/shameless-vibecoder/OveredV/releases/download/"
	clientReleaseCacheTTL    = 15 * time.Minute
	clientReleaseRetryBackof = 2 * time.Minute
)

type clientReleaseInfo struct {
	Tag           string `json:"tag"`
	URL           string `json:"url"`
	WinURL        string `json:"win_url,omitempty"`
	WinSize       int64  `json:"win_size,omitempty"`
	WinSHA256     string `json:"win_sha256,omitempty"`
	LinuxURL      string `json:"linux_url,omitempty"`
	LinuxSize     int64  `json:"linux_size,omitempty"`
	LinuxSHA256   string `json:"linux_sha256,omitempty"`
	SHA256SumsURL string `json:"sha256sums_url,omitempty"`
}

func parseGitHubSHA256Digest(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if !strings.HasPrefix(s, "sha256:") {
		return ""
	}
	hexPart := s[len("sha256:"):]
	if len(hexPart) != 64 {
		return ""
	}
	for i := 0; i < len(hexPart); i++ {
		c := hexPart[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return ""
		}
	}
	return hexPart
}

func validReleaseTag(tag string) bool {
	if len(tag) < 6 || len(tag) > 48 || tag[0] != 'v' {
		return false
	}
	rest := tag[1:]
	ver := rest
	suffix := ""
	if idx := strings.IndexByte(rest, '-'); idx >= 0 {
		ver = rest[:idx]
		suffix = rest[idx+1:]
		if suffix == "" {
			return false
		}
		for i := 0; i < len(suffix); i++ {
			c := suffix[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
				return false
			}
		}
	}
	parts := strings.Split(ver, ".")
	if len(parts) != 3 {
		return false
	}
	for _, p := range parts {
		if p == "" {
			return false
		}
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '9' {
				return false
			}
		}
	}
	return true
}

func fetchClientReleaseFromAPI(endpoint string) (clientReleaseInfo, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return clientReleaseInfo{}, false
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "OveredLink")
	resp, err := (&http.Client{Timeout: 4 * time.Second}).Do(req)
	if err != nil {
		return clientReleaseInfo{}, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return clientReleaseInfo{}, false
	}
	var gh struct {
		TagName string `json:"tag_name"`
		HTMLURL string `json:"html_url"`
		Assets  []struct {
			Name               string `json:"name"`
			BrowserDownloadURL string `json:"browser_download_url"`
			Size               int64  `json:"size"`
			Digest             string `json:"digest"`
		} `json:"assets"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&gh); err != nil {
		return clientReleaseInfo{}, false
	}
	tag := strings.TrimSpace(gh.TagName)
	if !validReleaseTag(tag) {
		return clientReleaseInfo{}, false
	}
	expectedURL := clientReleaseURLPrefix + tag
	htmlURL := strings.TrimSpace(gh.HTMLURL)
	if htmlURL != "" && htmlURL != expectedURL {
		return clientReleaseInfo{}, false
	}
	info := clientReleaseInfo{Tag: tag, URL: expectedURL}
	assetBase := clientReleaseAssetPrefix + tag + "/"
	for _, a := range gh.Assets {
		name := strings.TrimSpace(a.Name)
		dl := strings.TrimSpace(a.BrowserDownloadURL)
		if name == "" || dl != assetBase+name {
			continue
		}
		var sz int64
		if a.Size > 0 {
			sz = a.Size
		}
		sha := parseGitHubSHA256Digest(a.Digest)
		switch name {
		case "OveredV-win64.zip":
			info.WinURL = dl
			info.WinSize = sz
			info.WinSHA256 = sha
		case "OveredV-x86_64.AppImage":
			info.LinuxURL = dl
			info.LinuxSize = sz
			info.LinuxSHA256 = sha
		case "SHA256SUMS.txt":
			info.SHA256SumsURL = dl
		}
	}
	return info, true
}

func (s *Server) snapshotClientRelease() clientReleaseInfo {
	fallback := clientReleaseInfo{Tag: defaultClientReleaseTag, URL: defaultClientReleaseURL}
	endpoint := strings.TrimSpace(s.cfg.ClientReleaseAPI)
	if endpoint == "" || strings.EqualFold(endpoint, "off") || strings.EqualFold(endpoint, "none") {
		return fallback
	}

	for {
		now := time.Now()
		s.releaseMu.Lock()
		cached := s.releaseCached
		if cached.Tag != "" && now.Sub(s.releaseCachedAt) < clientReleaseCacheTTL {
			s.releaseMu.Unlock()
			return cached
		}
		if !s.releaseFailedAt.IsZero() && now.Sub(s.releaseFailedAt) < clientReleaseRetryBackof {
			s.releaseMu.Unlock()
			if cached.Tag != "" {
				return cached
			}
			return fallback
		}
		if waitCh := s.releaseWait; waitCh != nil {
			s.releaseMu.Unlock()
			<-waitCh
			continue
		}
		waitCh := make(chan struct{})
		s.releaseWait = waitCh
		s.releaseMu.Unlock()

		info, ok := fetchClientReleaseFromAPI(endpoint)
		doneAt := time.Now()

		s.releaseMu.Lock()
		if ok {
			s.releaseCached = info
			s.releaseCachedAt = doneAt
			s.releaseFailedAt = time.Time{}
		} else {
			s.releaseFailedAt = doneAt
			if s.releaseCached.Tag != "" {
				info = s.releaseCached
			} else {
				info = fallback
			}
		}
		s.releaseWait = nil
		close(waitCh)
		s.releaseMu.Unlock()
		return info
	}
}

type leaderboardEntry struct {
	Rank  int    `json:"rank"`
	Pilot string `json:"pilot"`
	Score int64  `json:"score"`
	When  uint64 `json:"when"`
}

type rpcnScoreCacheEntry struct {
	fetchedAt time.Time
	snap      leaderboardSnapshot
}

type leaderboardSnapshot struct {
	Enabled bool               `json:"enabled"`
	Source  string             `json:"source,omitempty"`
	Board   string             `json:"board,omitempty"`
	Entries []leaderboardEntry `json:"entries"`
}

func (s *Server) rpcnScoreBaseURL() string {
	base := strings.TrimSpace(s.cfg.RPCNStatsURL)
	if base == "" {
		return ""
	}
	base = strings.TrimRight(base, "/")
	if strings.HasSuffix(base, "/usage") {
		base = strings.TrimSuffix(base, "/usage")
	}
	return base + "/score"
}

func (s *Server) fetchRPCNLeaderboard(comID, boardID string) (leaderboardSnapshot, bool) {
	base := s.rpcnScoreBaseURL()
	if base == "" || comID == "" || boardID == "" {
		return leaderboardSnapshot{}, false
	}
	// Restrict boardID to ASCII digits to prevent path injection against loopback StatServer.
	for i := 0; i < len(boardID); i++ {
		if boardID[i] < '0' || boardID[i] > '9' {
			return leaderboardSnapshot{}, false
		}
	}
	key := comID + ":" + boardID
	s.rpcnMu.Lock()
	if s.rpcnScoresCached != nil {
		if cached, ok := s.rpcnScoresCached[key]; ok && time.Since(cached.fetchedAt) < 10*time.Second {
			s.rpcnMu.Unlock()
			return cached.snap, true
		}
	}
	s.rpcnMu.Unlock()

	resp, err := rpcnHTTPClient.Get(base + "/" + comID + "/" + boardID)
	if err != nil {
		return leaderboardSnapshot{}, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return leaderboardSnapshot{}, false
	}
	var payload struct {
		BoardID uint32 `json:"board_id"`
		Scores  []struct {
			Rank       int    `json:"rank"`
			NPID       string `json:"npid"`
			OnlineName string `json:"online_name"`
			Score      int64  `json:"score"`
			Timestamp  int64  `json:"timestamp"`
		} `json:"scores"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 512*1024)).Decode(&payload); err != nil {
		return leaderboardSnapshot{}, false
	}
	limit := len(payload.Scores)
	if limit > 20 {
		limit = 20
	}
	entries := make([]leaderboardEntry, 0, limit)
	for i := 0; i < limit; i++ {
		sc := payload.Scores[i]
		pilot := strings.TrimSpace(sc.OnlineName)
		if pilot == "" {
			pilot = strings.TrimSpace(sc.NPID)
		}
		var when uint64
		if sc.Timestamp > 0 {
			when = uint64(sc.Timestamp)
			if when > 1_000_000_000_000 {
				// RPCN stores PSN timestamps in microseconds since epoch; normalize to Unix seconds.
				when /= 1_000_000
			}
		}
		rank := sc.Rank
		if rank <= 0 {
			rank = i + 1
		}
		entries = append(entries, leaderboardEntry{
			Rank:  rank,
			Pilot: pilot,
			Score: sc.Score,
			When:  when,
		})
	}
	snap := leaderboardSnapshot{
		Enabled: true,
		Source:  "rpcn",
		Board:   key,
		Entries: entries,
	}
	s.rpcnMu.Lock()
	if s.rpcnScoresCached == nil {
		s.rpcnScoresCached = make(map[string]rpcnScoreCacheEntry, 4)
	}
	if len(s.rpcnScoresCached) >= 16 {
		for k, v := range s.rpcnScoresCached {
			if time.Since(v.fetchedAt) >= 10*time.Second {
				delete(s.rpcnScoresCached, k)
			}
		}
	}
	s.rpcnScoresCached[key] = rpcnScoreCacheEntry{fetchedAt: time.Now(), snap: snap}
	s.rpcnMu.Unlock()
	return snap, true
}

func resolveLeaderboardTitle(titleFilter string) (comID string, ok bool) {
	tf := strings.ToLower(strings.TrimSpace(titleFilter))
	switch tf {
	case "":
		return "", true
	case "acv", "v", "blus30516", "npwr03050_00":
		return "NPWR03050_00", true
	case "acvd", "vd", "blus31194", "npwr04749_00":
		return "NPWR04749_00", true
	default:
		return "", false
	}
}

func (s *Server) snapshotLeaderboards(titleFilter, boardFilter string) (leaderboardSnapshot, bool) {
	wantCom, okTitle := resolveLeaderboardTitle(titleFilter)
	if !okTitle {
		return leaderboardSnapshot{}, false
	}
	wantBoard := strings.TrimSpace(boardFilter)
	if wantBoard != "" {
		for i := 0; i < len(wantBoard); i++ {
			if wantBoard[i] < '0' || wantBoard[i] > '9' {
				return leaderboardSnapshot{}, false
			}
		}
	}

	// Full-stack / OVERED deployments expose live RPCN StatServer scoreboards
	// (including ACV Board 1 and ACVD Hardcore Mode Board 2) even when PSNR
	// Independent mode is unranked.
	if s.rpcnScoreBaseURL() != "" {
		com := wantCom
		if com == "" {
			com = "NPWR03050_00"
		}
		if wantBoard != "" {
			if snap, ok := s.fetchRPCNLeaderboard(com, wantBoard); ok {
				return snap, true
			}
			return leaderboardSnapshot{Enabled: true, Source: "rpcn", Board: com + ":" + wantBoard, Entries: []leaderboardEntry{}}, true
		}
		candidates := []string{"1"}
		if com == "NPWR04749_00" {
			candidates = []string{"2", "1"}
		}
		var firstOK *leaderboardSnapshot
		for _, bid := range candidates {
			if snap, ok := s.fetchRPCNLeaderboard(com, bid); ok {
				if len(snap.Entries) > 0 {
					return snap, true
				}
				if firstOK == nil {
					cp := snap
					firstOK = &cp
				}
			}
		}
		if firstOK != nil {
			return *firstOK, true
		}
		return leaderboardSnapshot{Enabled: true, Source: "rpcn", Board: com + ":" + candidates[0], Entries: []leaderboardEntry{}}, true
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cfg.Unranked {
		return leaderboardSnapshot{Enabled: false, Entries: []leaderboardEntry{}}, true
	}
	var bestKey string
	var bestBoard *board
	if wantCom != "" && wantBoard != "" {
		k := wantCom + ":" + wantBoard
		if b, ok := s.scores[k]; ok {
			bestKey = k
			bestBoard = b
		}
	} else if wantCom != "" {
		// Default primary board for ACVD: Hardcore (2) if populated, else AC5 Total (1);
		// for ACV: board 1.
		preferred := []string{wantCom + ":1"}
		if wantCom == "NPWR04749_00" {
			preferred = []string{"NPWR04749_00:2", "NPWR04749_00:1"}
		}
		for _, pk := range preferred {
			if b, ok := s.scores[pk]; ok && len(b.Entries) > 0 {
				bestKey = pk
				bestBoard = b
				break
			}
		}
		if bestBoard == nil {
			prefix := wantCom + ":"
			for k, b := range s.scores {
				if strings.HasPrefix(k, prefix) && (bestBoard == nil || len(b.Entries) > len(bestBoard.Entries)) {
					bestKey = k
					bestBoard = b
				}
			}
		}
	} else if wantBoard != "" {
		k := "NPWR03050_00:" + wantBoard
		if b, ok := s.scores[k]; ok {
			bestKey = k
			bestBoard = b
		}
	} else {
		// Pick primary ACV board if present, else the largest populated board.
		for k, b := range s.scores {
			if k == "NPWR03050_00:1" {
				bestKey = k
				bestBoard = b
				break
			}
			if bestBoard == nil || len(b.Entries) > len(bestBoard.Entries) {
				bestKey = k
				bestBoard = b
			}
		}
	}
	all := ordered(bestBoard)
	if len(all) > 20 {
		all = all[:20]
	}
	entries := make([]leaderboardEntry, 0, len(all))
	for i, e := range all {
		entries = append(entries, leaderboardEntry{
			Rank:  i + 1,
			Pilot: e.Name,
			Score: e.Value,
			When:  e.When,
		})
	}
	return leaderboardSnapshot{Enabled: true, Source: "psnr", Board: bestKey, Entries: entries}, true
}
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	jsonReply := func(w http.ResponseWriter, r *http.Request, v any) {
		if r.Method != "GET" {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("/api/stats", func(w http.ResponseWriter, r *http.Request) {
		title, _, _, ok := s.resolveRequestWorld(r)
		if !ok {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"unsupported world title"}`))
			return
		}
		jsonReply(w, r, s.snapshotStatsForTitle(title))
	})
	mux.HandleFunc("/api/world/status", func(w http.ResponseWriter, r *http.Request) {
		title, _, _, ok := s.resolveRequestWorld(r)
		if !ok {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"unsupported world title"}`))
			return
		}
		jsonReply(w, r, s.worldStatusPayloadForTitle(title))
	})
	mux.HandleFunc("/api/competitive/ruleset", func(w http.ResponseWriter, r *http.Request) {
		title, _, _, ok := s.resolveRequestWorld(r)
		if !ok {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"unsupported world title"}`))
			return
		}
		jsonReply(w, r, s.competitivePolicySnapshotForTitle(title))
	})
	mux.HandleFunc("/api/world/seasons", func(w http.ResponseWriter, r *http.Request) {
		title, hooks, has, ok := s.resolveRequestWorld(r)
		if !ok {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"unsupported world title"}`))
			return
		}
		if has && hooks.SeasonsFn != nil {
			jsonReply(w, r, hooks.SeasonsFn())
			return
		}
		if has && hooks.StatusFn != nil {
			raw, err := json.Marshal(hooks.StatusFn())
			if err == nil {
				var m map[string]any
				if json.Unmarshal(raw, &m) == nil {
					archives, _ := m["hall_of_fame"]
					if archives == nil {
						archives = []any{}
					}
					jsonReply(w, r, map[string]any{
						"enabled":         m["enabled"],
						"title":           title,
						"season":          m["season"],
						"season_days":     m["season_days"],
						"active_bosses":   m["active_bosses"],
						"upcoming_bosses": m["upcoming_bosses"],
						"boss_catalog":    m["boss_catalog"],
						"top_teams":       m["top_teams"],
						"top_pilots":      m["top_pilots"],
						"archives":        archives,
					})
					return
				}
			}
		}
		jsonReply(w, r, map[string]any{
			"enabled":  false,
			"title":    title,
			"archives": []any{},
		})
	})
	mux.HandleFunc("/api/world/territories", func(w http.ResponseWriter, r *http.Request) {
		title, hooks, has, ok := s.resolveRequestWorld(r)
		if !ok {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"unsupported world title"}`))
			return
		}
		if !has || hooks.TerritoriesFn == nil {
			resp := map[string]any{"enabled": false, "areas": []any{}}
			if title == worldcore.TitleACVD {
				resp["title"] = worldcore.TitleACVD
			}
			jsonReply(w, r, resp)
			return
		}
		jsonReply(w, r, hooks.TerritoriesFn())
	})
	servePubKey := func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		_, hooks, has, ok := s.resolveRequestWorld(r)
		if !ok {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"unsupported world title"}`))
			return
		}
		if !has || len(hooks.PubKeyPEM) == 0 {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/x-pem-file")
		w.Header().Set("Content-Disposition", `attachment; filename="publickey.pem"`)
		w.Header().Set("Cache-Control", "public, max-age=3600")
		_, _ = w.Write(hooks.PubKeyPEM)
	}
	mux.HandleFunc("/api/world/pubkey", servePubKey)
	mux.HandleFunc("/api/world/publickey.pem", servePubKey)
	mux.HandleFunc("/api/acvd/world/publickey.pem", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("title") == "" {
			q.Set("title", worldcore.TitleACVD)
			r2 := r.Clone(r.Context())
			r2.URL.RawQuery = q.Encode()
			servePubKey(w, r2)
			return
		}
		servePubKey(w, r)
	})
	mux.HandleFunc("/api/world/rpcs3-patch", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		_, hooks, has, ok := s.resolveRequestWorld(r)
		if !ok {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"unsupported world title"}`))
			return
		}
		if !has || len(hooks.PubKeyPEM) == 0 || hooks.PublicHost == "" || hooks.GatePort == 0 || hooks.PatchBuilder == nil {
			http.NotFound(w, r)
			return
		}
		patchYAML, ok := hooks.PatchBuilder(hooks.PublicHost, hooks.GatePort)
		if !ok {
			http.NotFound(w, r)
			return
		}
		fname := hooks.PatchFilename
		if fname == "" {
			fname = "overedlink_acv_world_patch.yml"
		}
		w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename=%q`, fname))
		w.Header().Set("Cache-Control", "public, max-age=3600")
		_, _ = w.Write([]byte(patchYAML))
	})
	mux.HandleFunc("/api/pilot", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		title, hooks, has, ok := s.resolveRequestWorld(r)
		if !ok {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"unsupported world title"}`))
			return
		}
		name := strings.TrimSpace(r.URL.Query().Get("name"))
		if !validPilotName(name) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid pilot name"}`))
			return
		}
		if has && hooks.PilotLookupFn != nil {
			jsonReply(w, r, hooks.PilotLookupFn(name))
			return
		}
		resp := map[string]any{"found": false, "pilot": name}
		if title == worldcore.TitleACVD {
			resp["title"] = worldcore.TitleACVD
		}
		jsonReply(w, r, resp)
	})
	mux.HandleFunc("/api/leaderboards", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		q := r.URL.Query()
		titleParam := q.Get("title")
		if strings.TrimSpace(titleParam) == "" && worldcore.TitleFromHost(r.Host) == worldcore.TitleACVD {
			titleParam = worldcore.TitleACVD
		}
		snap, ok := s.snapshotLeaderboards(titleParam, q.Get("board"))
		if !ok {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"unsupported leaderboard title or board"}`))
			return
		}
		jsonReply(w, r, snap)
	})
	mux.HandleFunc("/api/client-release", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=300")
		_ = json.NewEncoder(w).Encode(s.snapshotClientRelease())
	})
	mux.HandleFunc("/api/map", func(w http.ResponseWriter, r *http.Request) {
		mp := s.snapshotMap()
		switch r.URL.Query().Get("v") {
		case "3":
			jsonReply(w, r, mp)
		case "2":
			jsonReply(w, r, mp.toV2())
		default:
			jsonReply(w, r, mp.toV1())
		}
	})
	s.registerRPCNWebRoutes(mux)
	mux.HandleFunc("/regulation/", func(w http.ResponseWriter, r *http.Request) {
		if s.cfg.RegulationHandler == nil {
			http.NotFound(w, r)
			return
		}
		s.cfg.RegulationHandler.ServeHTTP(w, r)
	})
	var files http.Handler = http.FileServer(http.FS(web.Files))
	if s.cfg.WebDir != "" {
		files = http.FileServer(http.Dir(s.cfg.WebDir))
	}
	mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache")
		files.ServeHTTP(w, r)
	}))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; object-src 'none'; frame-ancestors 'none'")
		ip := s.clientIPForRateLimit(r)
		allowed := ip != nil && s.allowHTTP(s.key(ip))
		if !allowed {
			http.Error(w, "rate limit", 429)
			return
		}
		mux.ServeHTTP(w, r)
	})
}
