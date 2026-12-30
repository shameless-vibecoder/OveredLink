// SPDX-License-Identifier: MIT
package psnr

import (
	"crypto/rand"
	"sort"
	"strings"
	"time"
)

func code(n uint32) []byte { var e enc; e.n32(n); return e }
func (s *Server) send(c *client, t byte, req uint32, b []byte) {
	s.sendWithPolicy(c, t, req, b, false)
}
func (s *Server) sendWithPolicy(c *client, t byte, req uint32, b []byte, dropOnFull bool) {
	f := frame(t, req, b)
	if f == nil {
		f = frame(Error, req, code(ELimit))
	}
	if c.queued.Add(int64(len(f))) > 128<<10 {
		c.queued.Add(-int64(len(f)))
		if !dropOnFull {
			c.conn.Close()
		}
		return
	}
	select {
	case c.out <- f:
	default:
		c.queued.Add(-int64(len(f)))
		if !dropOnFull {
			c.conn.Close()
		}
	}
}
func (s *Server) hello(c *client, p []byte) uint32 {
	if len(p) != 30 {
		if len(p) < 32 || int(u16(p[30:])) != len(p)-32 {
			return EBadRequest
		}
	}
	c.title = strings.TrimRight(string(p[:12]), "\x00")
	c.name = strings.TrimRight(string(p[12:28]), "\x00")
	c.port = u16(p[28:])
	if c.title == "" || c.name == "" {
		return EBadRequest
	}
	if _, banned := s.bannedNames[strings.ToLower(c.name)]; banned {
		return ERefused
	}
	for _, v := range s.users {
		if v.title == c.title && v.name == c.name {
			return ENameTaken
		}
	}
	for i := 0; i < 65535; i++ {
		s.nextUser = s.nextUser%65535 + 1
		if s.users[s.nextUser] == nil {
			c.id = s.nextUser
			break
		}
	}
	if c.id == 0 {
		return ELimit
	}
	var token [4]byte
	if _, err := rand.Read(token[:]); err != nil {
		return ELimit
	}
	c.token = u32(token[:])
	s.users[c.id] = c
	return 0
}

// RFC 2544 non-Internet benchmark range (198.18.0.0/15): never routed on the public
// Internet and not flagged as a LAN/local address by ps3recomp's ps3_net_ip_local().
func synthetic(id uint32) []byte { return []byte{198, 18, byte(id >> 8), byte(id)} }
func (s *Server) writeEndpointIP(dst []byte, c *client) {
	if s.cfg.RelayOnly {
		dst[0] = 198
		dst[1] = 18
		dst[2] = byte(c.id >> 8)
		dst[3] = byte(c.id)
		return
	}
	if c.udp != nil {
		if ip4 := c.udp.IP.To4(); ip4 != nil {
			copy(dst[:4], ip4)
			return
		}
	}
	if ip4 := c.ip.To4(); ip4 != nil {
		copy(dst[:4], ip4)
		return
	}
	clear(dst[:4])
}
func (s *Server) endpointIP(c *client) []byte {
	var ip [4]byte
	s.writeEndpointIP(ip[:], c)
	return ip[:]
}
func (s *Server) endpointPort(c *client) uint16 {
	if s.cfg.RelayOnly {
		return 3658
	}
	if c.udp != nil {
		return uint16(c.udp.Port)
	}
	return c.port
}
func memberIDs(r *room) []uint16 {
	ids := make([]uint16, 0, len(r.members))
	for id := range r.members {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	return ids
}
func (s *Server) member(r *room, id uint16) []byte {
	c := r.members[id]
	var e enc
	e.n16(id)
	e.n32(c.id)
	e.fixed(c.name, 16)
	e.raw(s.endpointIP(c))
	e.n16(s.endpointPort(c))
	if id == r.owner {
		e.b(1)
	} else {
		e.b(0)
	}
	e.blob(r.data[id])
	return e
}
func (s *Server) broadcast(r *room, t byte, p []byte, except *client) {
	// Keep control-plane notifications (MemberJoined/MemberLeft/RoomData) reliable so
	// rosters never silently desync.
	for _, v := range r.members {
		if v != except {
			s.send(v, t, 0, p)
		}
	}
}
func (s *Server) broadcastBestEffort(r *room, t byte, p []byte, except *client) {
	// Drop disposable RoomMsg broadcasts for congested receivers rather than disconnecting peers.
	for _, v := range r.members {
		if v != except {
			s.sendWithPolicy(v, t, 0, p, true)
		}
	}
}
func (s *Server) joined(c *client, r *room, data []byte, req uint32) {
	var mid uint16
	for mid = 1; r.members[mid] != nil; mid++ {
	}
	r.members[mid] = c
	r.data[mid] = append([]byte(nil), data...)
	c.rooms[r.id] = mid
	if r.owner == 0 {
		r.owner = mid
	}
	// Push ROUTE (flags=3: stream + UDP relay) BEFORE ROOM_JOINED / MEMBER_JOINED so
	// clients mark peers as forced-relay before signaling fires (no direct UDP punches).
	for _, v := range r.members {
		var route enc
		route.n64(r.id)
		route.n32(v.id)
		route.b(3)
		s.send(c, Route, 0, route)
		if v != c {
			route = nil
			route.n64(r.id)
			route.n32(c.id)
			route.b(3)
			s.send(v, Route, 0, route)
		}
	}
	var e enc
	e.n64(r.id)
	e.n16(mid)
	e.n16(r.owner)
	e.b(r.max)
	e.n32(r.flags)
	e.blob(r.ext)
	e.blob(r.in)
	e.b(byte(len(r.members)))
	for _, id := range memberIDs(r) {
		e.raw(s.member(r, id))
	}
	s.send(c, RoomJoined, req, e)
	e = nil
	e.n64(r.id)
	e.raw(s.member(r, mid))
	s.broadcast(r, MemberJoined, e, c)
}
func (s *Server) remove(c *client, r *room) {
	mid := c.rooms[r.id]
	delete(c.rooms, r.id)
	delete(r.members, mid)
	delete(r.data, mid)
	if r.memberTeam != nil {
		delete(r.memberTeam, mid)
	}
	if r.memberGroup != nil {
		delete(r.memberGroup, mid)
	}
	if r.memberFlags != nil {
		delete(r.memberFlags, mid)
	}
	if len(r.members) == 0 {
		delete(s.rooms, r.id)
	} else {
		if mid == r.owner {
			r.owner = memberIDs(r)[0]
		}
		var e enc
		e.n64(r.id)
		e.n16(mid)
		e.n16(r.owner)
		s.broadcast(r, MemberLeft, e, nil)
	}
	for _, st := range s.streams {
		if st.room == r.id && (st.from == c.id || st.to == c.id) {
			st.abort()
		}
	}
}
func (s *Server) depart(c *client) {
	for id := range c.rooms {
		if r := s.rooms[id]; r != nil {
			s.remove(c, r)
		}
	}
	for _, st := range s.streams {
		if st.from == c.id || st.to == c.id {
			st.abort()
		}
	}
}
func (s *Server) shared(a, b *client) uint64 {
	if a == nil || b == nil || a == b {
		return 0
	}
	for id := range a.rooms {
		if b.rooms[id] != 0 {
			return id
		}
	}
	return 0
}
func validAttrs(b []byte) bool {
	d := dec{b: b}
	n := 0
	for len(d.b) > 0 && !d.bad {
		d.n16()
		kind := d.b8()
		if kind == 0 {
			d.n32()
		} else if kind == 1 {
			d.blob()
		} else {
			return false
		}
		n++
		if n > 64 {
			return false
		}
	}
	return d.done()
}
func roomBudget(r *room, ext, in, member []byte) bool {
	n := 22 + len(ext) + len(in) + 31*int(r.max) + len(member)
	for _, d := range r.data {
		n += len(d)
	}
	return n <= 65531
}

type rawAttrEntry struct {
	id  uint16
	raw []byte
}

func splitAttrEntries(b []byte) ([]rawAttrEntry, bool) {
	d := dec{b: b}
	var out []rawAttrEntry
	for len(d.b) > 0 && !d.bad {
		start := d.b
		id := d.n16()
		kind := d.b8()
		if kind == 0 {
			d.n32()
		} else if kind == 1 {
			d.blob()
		} else {
			return nil, false
		}
		if d.bad {
			return nil, false
		}
		consumed := len(start) - len(d.b)
		out = append(out, rawAttrEntry{id: id, raw: start[:consumed]})
		if len(out) > 64 {
			return nil, false
		}
	}
	if !d.done() {
		return nil, false
	}
	return out, true
}

func mergeMemberAttrs(existing, incoming []byte) ([]byte, bool) {
	inEntries, ok := splitAttrEntries(incoming)
	if !ok {
		return nil, false
	}
	if len(inEntries) == 0 {
		return append([]byte(nil), existing...), true
	}
	curEntries, ok := splitAttrEntries(existing)
	if !ok {
		curEntries = nil
	}
	idxByID := make(map[uint16]int, len(curEntries)+len(inEntries))
	for i, e := range curEntries {
		idxByID[e.id] = i
	}
	for _, e := range inEntries {
		if idx, found := idxByID[e.id]; found {
			curEntries[idx] = e
		} else {
			if len(curEntries) >= 64 {
				return nil, false
			}
			idxByID[e.id] = len(curEntries)
			curEntries = append(curEntries, e)
		}
	}
	total := 0
	for _, e := range curEntries {
		total += len(e.raw)
	}
	merged := make([]byte, 0, total)
	for _, e := range curEntries {
		merged = append(merged, e.raw...)
	}
	return merged, true
}

func parseSetMemberDataPayload(rem []byte, _ uint16, prevTeam, prevGroup byte, prevFlags uint32) (newTeam, newGroup byte, newFlags uint32, attrs []byte, ok bool) {
	// 1. Primary canonical PSNR form (matching JoinRoom 0x12): room:u64 | data:blob.
	if len(rem) >= 2 && int(u16(rem[:2])) == len(rem)-2 && validAttrs(rem[2:]) {
		return prevTeam, prevGroup, prevFlags, rem[2:], true
	}
	checkTrailingBlob := func(hdrLen int) ([]byte, bool) {
		if len(rem) < hdrLen+2 {
			return nil, false
		}
		dl := int(u16(rem[hdrLen : hdrLen+2]))
		if hdrLen+2+dl != len(rem) {
			return nil, false
		}
		data := rem[hdrLen+2:]
		if !validAttrs(data) {
			return nil, false
		}
		return data, true
	}
	// 2. Explicit tagged extended header (0xFE cannot collide with canonical 2-byte blob lengths <= 4096):
	//    0xFE | mask:u8 (bit0=team, bit1=group [including explicit 0 clear], bit2=flags) |
	//    team:u8 | group_id:u8 | flag_filter:u32 | flag_attr:u32 | data:blob.
	if len(rem) >= 14 && rem[0] == 0xFE {
		if data, ok := checkTrailingBlob(12); ok {
			mask := rem[1]
			if mask&^0x07 != 0 {
				return 0, 0, 0, nil, false
			}
			t, g, f := prevTeam, prevGroup, prevFlags
			if mask&0x01 != 0 {
				t = rem[2]
			}
			if mask&0x02 != 0 {
				g = rem[3]
			}
			if mask&0x04 != 0 {
				filter, attr := u32(rem[4:8]), u32(rem[8:12])
				f = (prevFlags &^ filter) | (attr & filter)
			}
			return t, g, f, data, true
		}
	}
	// 3. Extended metadata header: team:u8 (<= 16) | flag_filter:u32 | flag_attr:u32 | data:blob.
	if len(rem) >= 11 && rem[0] <= 16 {
		if data, ok := checkTrailingBlob(9); ok {
			filter, attr := u32(rem[1:5]), u32(rem[5:9])
			return rem[0], prevGroup, (prevFlags &^ filter) | (attr & filter), data, true
		}
	}
	return 0, 0, 0, nil, false
}
func (s *Server) request(c *client, t byte, req uint32, p []byte) {
	fail := func(n uint32) { s.send(c, Error, req, code(n)) }
	d := dec{b: p}
	switch t {
	case Hello:
		fail(EBadRequest)
	case Heartbeat:
		if len(p) != 0 {
			fail(EBadRequest)
		} else {
			s.send(c, OK, req, nil)
		}
	case CreateRoom:
		max := d.b8()
		flags := d.n32()
		ext, in, mine := d.blob(), d.blob(), d.blob()
		if !d.done() || max == 0 || !validAttrs(ext) || !validAttrs(in) || !validAttrs(mine) {
			fail(EBadRequest)
			return
		}
		if len(s.rooms) >= 1024 || len(c.rooms) >= 8 {
			fail(ELimit)
			return
		}
		_, pinnedDigests := s.serverPinnedRegulationDigests(c.title)
		rs, normFlags, normExt, err := ExtractAndNormalizeCompetitiveRoom(flags, ext, in, pinnedDigests)
		if err != nil {
			fail(ERefused)
			return
		}
		if rs != nil {
			if err := ValidateMemberForCompetitiveRoom(*rs, mine, pinnedDigests); err != nil {
				fail(ERefused)
				return
			}
		}
		r := &room{title: c.title, max: max, flags: normFlags, ext: normExt, in: in, ruleset: rs, members: make(map[uint16]*client), data: make(map[uint16][]byte)}
		if !roomBudget(r, normExt, in, mine) {
			fail(ELimit)
			return
		}
		s.nextRoom++
		r.id = s.nextRoom
		s.rooms[r.id] = r
		s.joined(c, r, mine, req)
	case SearchRooms:
		off, n := int(d.n16()), int(d.n16())
		if !d.done() {
			fail(EBadRequest)
			return
		}
		if n > 100 {
			n = 100
		}
		ids := make([]uint64, 0)
		for id, r := range s.rooms {
			if r.title == c.title {
				ids = append(ids, id)
			}
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
		var entries enc
		count := 0
		for i := off; i < len(ids) && count < n; i++ {
			r := s.rooms[ids[i]]
			var e enc
			e.n64(r.id)
			e.fixed(r.members[r.owner].name, 16)
			e.b(byte(len(r.members)))
			e.b(r.max)
			e.n32(r.flags)
			e.blob(r.ext)
			if len(entries)+len(e) > 65527 {
				break
			}
			entries.raw(e)
			count++
		}
		var e enc
		e.n16(uint16(len(ids)))
		e.n16(uint16(count))
		e.raw(entries)
		// sceNpMatching2 on_search checks p+34 before reading a 32-byte
		// fixed entry. Two ignored trailing bytes let it see empty attrs.
		if count > 0 {
			e.n16(0)
		}
		s.send(c, RoomList, req, e)
	case JoinRoom:
		id := d.n64()
		data := d.blob()
		if !d.done() || !validAttrs(data) {
			fail(EBadRequest)
			return
		}
		r := s.rooms[id]
		if r == nil || r.title != c.title {
			fail(ENotFound)
			return
		}
		if c.rooms[id] != 0 {
			fail(EBadRequest)
			return
		}
		if len(r.members) >= int(r.max) {
			fail(ERoomFull)
			return
		}
		if len(c.rooms) >= 8 || !roomBudget(r, r.ext, r.in, data) {
			fail(ELimit)
			return
		}
		if r.ruleset != nil {
			_, pinnedDigests := s.serverPinnedRegulationDigests(r.title)
			if err := ValidateMemberForCompetitiveRoom(*r.ruleset, data, pinnedDigests); err != nil {
				fail(ERefused)
				return
			}
		}
		s.joined(c, r, data, req)
	case LeaveRoom, SetRoomData, SetMemberData, RoomMessage, KickMember:
		id := d.n64()
		if d.bad {
			fail(EBadRequest)
			return
		}
		r := s.rooms[id]
		if r == nil {
			fail(ENotFound)
			return
		}
		mid := c.rooms[id]
		if mid == 0 {
			fail(ENotInRoom)
			return
		}
		switch t {
		case LeaveRoom:
			if !d.done() {
				fail(EBadRequest)
				return
			}
			s.remove(c, r)
		case SetRoomData:
			which := d.b8()
			data := d.blob()
			if !d.done() || which > 2 || (which == 2 && len(data) != 4) || (which < 2 && !validAttrs(data)) {
				fail(EBadRequest)
				return
			}
			if mid != r.owner {
				fail(ENotOwner)
				return
			}
			ext, in, newFlags := r.ext, r.in, r.flags
			if which == 0 {
				ext = data
			}
			if which == 1 {
				in = data
			}
			if which == 2 {
				newFlags = u32(data)
			}
			if r.ruleset != nil || (newFlags&CompetitiveRoomFlag) != 0 {
				_, pinnedDigests := s.serverPinnedRegulationDigests(r.title)
				locked := len(r.members) > 1 || (s.cfg.MatchFlag != 0 && (r.flags&s.cfg.MatchFlag) != 0)
				if r.ruleset != nil && (newFlags&CompetitiveRoomFlag) == 0 {
					fail(ERefused)
					return
				}
				nextRS, normFlags, normExt, err := ExtractAndNormalizeCompetitiveRoom(newFlags, ext, in, pinnedDigests)
				if err != nil || (r.ruleset != nil && nextRS == nil) {
					fail(ERefused)
					return
				}
				if locked && r.ruleset != nil && *nextRS != *r.ruleset {
					fail(ERefused)
					return
				}
				if nextRS != nil {
					for mID := range r.members {
						if err := ValidateMemberForCompetitiveRoom(*nextRS, r.data[mID], pinnedDigests); err != nil {
							fail(ERefused)
							return
						}
					}
				}
				ext = normExt
				newFlags = normFlags
				if !roomBudget(r, ext, in, nil) {
					fail(ELimit)
					return
				}
				r.ruleset = nextRS
			} else if !roomBudget(r, ext, in, nil) {
				fail(ELimit)
				return
			}
			r.ext, r.in, r.flags = ext, in, newFlags
			var notify enc
			notify.n64(id)
			notify.b(which)
			switch which {
			case 0:
				notify.blob(r.ext)
			case 1:
				notify.blob(r.in)
			default:
				var fb enc
				fb.n32(r.flags)
				notify.blob(fb)
			}
			s.broadcast(r, RoomData, notify, c)
		case SetMemberData:
			var prevTeam, prevGroup byte
			var prevFlags uint32
			if r.memberTeam != nil {
				prevTeam = r.memberTeam[mid]
			}
			if r.memberGroup != nil {
				prevGroup = r.memberGroup[mid]
			}
			if r.memberFlags != nil {
				prevFlags = r.memberFlags[mid]
			}
			newTeam, newGroup, newFlags, incomingAttrs, ok := parseSetMemberDataPayload(d.b, mid, prevTeam, prevGroup, prevFlags)
			if !ok {
				fail(EBadRequest)
				return
			}
			mergedAttrs, ok := mergeMemberAttrs(r.data[mid], incomingAttrs)
			if !ok {
				fail(EBadRequest)
				return
			}
			if r.ruleset != nil {
				_, pinnedDigests := s.serverPinnedRegulationDigests(r.title)
				if err := ValidateMemberForCompetitiveRoom(*r.ruleset, mergedAttrs, pinnedDigests); err != nil {
					fail(ERefused)
					return
				}
			}
			n := 22 + len(r.ext) + len(r.in) + 31*int(r.max) + len(mergedAttrs)
			for k, existing := range r.data {
				if k != mid {
					n += len(existing)
				}
			}
			if n > 65531 || 23+len(mergedAttrs) > 65535 {
				fail(ELimit)
				return
			}
			r.data[mid] = mergedAttrs
			if newTeam != 0 || r.memberTeam != nil {
				if r.memberTeam == nil {
					r.memberTeam = make(map[uint16]byte)
				}
				r.memberTeam[mid] = newTeam
			}
			if newGroup != 0 || r.memberGroup != nil {
				if r.memberGroup == nil {
					r.memberGroup = make(map[uint16]byte)
				}
				r.memberGroup[mid] = newGroup
			}
			if newFlags != 0 || r.memberFlags != nil {
				if r.memberFlags == nil {
					r.memberFlags = make(map[uint16]uint32)
				}
				r.memberFlags[mid] = newFlags
			}
			pushAttrs := mergedAttrs
			if len(incomingAttrs) == 0 {
				pushAttrs = nil
			}
			// PSNR_MEMBER_DATA (0xA9): room:u64 | mid:u16 | team:u8 | prev_team:u8 | group_id:u8 |
			//                          flag_attr:u32 | prev_flag_attr:u32 | data_len:u16 | attrs
			var push enc
			push.n64(r.id)
			push.n16(mid)
			push.b(newTeam)
			push.b(prevTeam)
			push.b(newGroup)
			push.n32(newFlags)
			push.n32(prevFlags)
			push.blob(pushAttrs)
			s.broadcast(r, MemberData, push, nil)
		case RoomMessage:
			to := d.n16()
			data := d.blob()
			if !d.done() || len(data) > 65280 {
				fail(EBadRequest)
				return
			}
			now := time.Now()
			if c.bcastAt.IsZero() || now.Sub(c.bcastAt) >= time.Second {
				c.bcastAt = now
				c.bcastBytes = 0
			}
			const maxRoomMsgBytesPerSec = 256 << 10
			if c.bcastBytes+len(data) > maxRoomMsgBytesPerSec {
				fail(ELimit)
				return
			}
			c.bcastBytes += len(data)
			if to != 0 && r.members[to] == nil {
				fail(ENotFound)
				return
			}
			var e enc
			e.n64(id)
			e.n16(mid)
			e.n16(to)
			e.blob(data)
			if to == 0 {
				s.broadcastBestEffort(r, RoomMsg, e, nil)
			} else {
				s.sendWithPolicy(r.members[to], RoomMsg, 0, e, true)
			}
		case KickMember:
			target := d.n16()
			if !d.done() {
				fail(EBadRequest)
				return
			}
			if mid != r.owner {
				fail(ENotOwner)
				return
			}
			v := r.members[target]
			if v == nil {
				fail(ENotFound)
				return
			}
			if v == c {
				fail(EBadRequest)
				return
			}
			var e enc
			e.n64(id)
			s.send(v, Kicked, 0, e)
			s.remove(v, r)
		}
		s.send(c, OK, req, nil)
	case QueryPresence:
		count := int(d.b8())
		if d.bad || count > 64 {
			fail(EBadRequest)
			return
		}
		names := make([]string, count)
		for i := 0; i < count; i++ {
			names[i] = strings.TrimRight(string(d.take(16)), "\x00")
		}
		if !d.done() {
			fail(EBadRequest)
			return
		}
		byName := make(map[string]*client, len(s.users))
		for _, v := range s.users {
			if v.title == c.title {
				byName[v.name] = v
			}
		}
		var e enc
		e.b(byte(count))
		for _, nm := range names {
			e.fixed(nm, 16)
			v := byName[nm]
			if v == nil {
				e.b(0)
				e.n64(0)
				e.b(0)
				e.b(0)
				continue
			}
			var status byte = 1
			var rid uint64
			var cur, mx byte
			for id := range v.rooms {
				if r := s.rooms[id]; r != nil && (rid == 0 || id < rid) {
					rid = id
					cur = byte(len(r.members))
					mx = r.max
					if s.cfg.MatchFlag != 0 && r.flags&s.cfg.MatchFlag != 0 {
						status = 3
					} else {
						status = 2
					}
				}
			}
			e.b(status)
			e.n64(rid)
			e.b(cur)
			e.b(mx)
		}
		s.send(c, PresenceList, req, e)
	case SendInvite:
		targetName := strings.TrimRight(string(d.take(16)), "\x00")
		rid := d.n64()
		payload := d.blob()
		if !d.done() || targetName == "" || targetName == c.name || len(payload) > 256 {
			fail(EBadRequest)
			return
		}
		r := s.rooms[rid]
		if r == nil || r.title != c.title || c.rooms[rid] == 0 {
			fail(ENotInRoom)
			return
		}
		var target *client
		for _, v := range s.users {
			if v.title == c.title && v.name == targetName {
				target = v
				break
			}
		}
		if target == nil {
			fail(ENotFound)
			return
		}
		now := time.Now()
		if now.Sub(c.inviteAt) >= time.Second {
			c.inviteAt = now
			c.inviteCount = 0
		}
		if c.inviteCount >= 5 {
			fail(EBadRequest)
			return
		}
		c.inviteCount++
		var push enc
		push.n32(c.id)
		push.fixed(c.name, 16)
		push.n64(r.id)
		push.b(byte(len(r.members)))
		push.b(r.max)
		push.blob(payload)
		s.sendWithPolicy(target, InviteReceived, 0, push, true)
		s.send(c, OK, req, nil)
	case RecordScore, GetRanking, GetRankingByID:
		s.scoreRequest(c, t, req, p)
	default:
		fail(EBadRequest)
	}
}

func sharesRoom(a, b *client, id uint64) bool {
	return a != nil && b != nil && a != b && a.rooms[id] != 0 && b.rooms[id] != 0
}
