// SPDX-License-Identifier: MIT
package world

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

// In-Game World Mode Server Notices (RPC 1064 @SystemMsg) and Welcome Screen
// Carousel + Banner Images (RPC 1093 / 1094 @Welcome), bridged live with
// OveredLink's operator MOTD (announcement.json).

const (
	maxWelcomePages      = 8   // client hard cap (func_00FF8A90: idx == 8 break)
	maxWelcomeTitleUTF16 = 127 // 0x80 code units - NUL
	maxWelcomeBodyUTF16  = 511 // 0x200 code units - NUL
	maxWelcomePNGBytes   = 256 << 10
	maxNoticesPerPlayer  = 50 // client local notice buffer cap (func_00717E00 sends 50)
	maxWelcomeImageReqs  = 8

	// Binary-verified retail FMG event IDs for Notice.F2 (EBOOT.elf 0x01955C58):
	noticeTypeEnlistmentRequest  uint32 = 1000 // FMG 53400: received enlistment request
	noticeTypeNewTeamMember      uint32 = 1001 // FMG 53401: new team member joined
	noticeTypeTerritoryObtained  uint32 = 1004 // FMG 53404: obtained new territory
	noticeTypeTerritoryLost      uint32 = 1005 // FMG 53405: lost territory
	noticeTypeNewShopParts       uint32 = 1011 // FMG 53415: new parts available in shop
	noticeTypeTeamRankUp         uint32 = 1018 // FMG 53421: team rank went up
	noticeTypeTeamDischarged     uint32 = 2000 // FMG 53412: forcibly discharged from team
	noticeTypeEnlistmentAccepted uint32 = 2001 // FMG 53413: enlistment request accepted
	noticeTypeEnlistmentRejected uint32 = 2002 // FMG 53414: enlistment request rejected
	noticeTypeMoneyReceived      uint32 = 2003 // FMG 53424: money arrived from team member
	noticeTypePartsReceived      uint32 = 2004 // FMG 53425: parts arrived from team member
)

var pngSignature = []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n'}

// AnnouncementBanner mirrors psnr.Announcement without introducing a package cycle,
// allowing cmd/overedlink to bridge the active operator MOTD into RPC 1093 live.
type AnnouncementBanner struct {
	ID          string
	Level       string
	Title       string
	Message     string
	URL         string
	UpdatedUnix int64
	ExpiresUnix int64
}

// PlayerNotice represents one queued @SystemMsg event entry for RPC 1064.
type PlayerNotice struct {
	ID   uint32 `json:"id"`
	Type uint32 `json:"type"`
	Unix int64  `json:"unix"`
}

func clonePlayerNotices(in []PlayerNotice) []PlayerNotice {
	if len(in) == 0 {
		return nil
	}
	out := make([]PlayerNotice, len(in))
	copy(out, in)
	return out
}

// validRetailNoticeType ensures we never emit an unmapped Notice.F2 (which would
// render Japanese debug fallback text "未対応ニュース" on client).
func validRetailNoticeType(t uint32) bool {
	if (t >= 1000 && t <= 1020) || t == 1500 || (t >= 2000 && t <= 2004) {
		return true
	}
	return false
}

// SetAnnouncementProvider wires a live callback (e.g. psnr.Server.ActiveAnnouncement)
// so operator MOTD edits immediately surface on Page 1 of the in-game @Welcome carousel.
func (s *Server) SetAnnouncementProvider(fn func() *AnnouncementBanner) {
	s.mu.Lock()
	s.cfg.AnnouncementProvider = fn
	s.mu.Unlock()
}

func (s *Server) allocNoticeIDLocked() uint32 {
	s.nextNoticeID++
	if s.nextNoticeID == 0 {
		s.nextNoticeID = 1
	}
	return s.nextNoticeID
}

// pushPlayerNoticeLocked appends a valid retail @SystemMsg notice to player p's bounded ring.
func (s *Server) pushPlayerNoticeLocked(p *player, noticeType uint32, now time.Time) {
	if p == nil || !validRetailNoticeType(noticeType) {
		return
	}
	n := PlayerNotice{
		ID:   s.allocNoticeIDLocked(),
		Type: noticeType,
		Unix: now.UTC().Unix(),
	}
	p.notices = append(p.notices, n)
	if len(p.notices) > maxNoticesPerPlayer {
		p.notices = append([]PlayerNotice(nil), p.notices[len(p.notices)-maxNoticesPerPlayer:]...)
	}
}

// pushTeamNoticeLocked delivers a retail @SystemMsg notice to every member of teamID.
func (s *Server) pushTeamNoticeLocked(teamID uint32, noticeType uint32, now time.Time) {
	if teamID == 0 || !validRetailNoticeType(noticeType) {
		return
	}
	tm, ok := s.teams[teamID]
	if !ok {
		return
	}
	for _, m := range tm.F7 {
		if m.F1 == 0 {
			continue
		}
		if mp := s.playersByID[m.F1]; mp != nil {
			s.pushPlayerNoticeLocked(mp, noticeType, now)
		}
	}
}

// pushTeamLeaderNoticeLocked delivers a retail @SystemMsg notice to teamID's leader.
func (s *Server) pushTeamLeaderNoticeLocked(teamID uint32, noticeType uint32, now time.Time) {
	if teamID == 0 || !validRetailNoticeType(noticeType) {
		return
	}
	tm, ok := s.teams[teamID]
	if !ok {
		return
	}
	if tm.F8 != 0 {
		if lp := s.playersByID[tm.F8]; lp != nil {
			s.pushPlayerNoticeLocked(lp, noticeType, now)
		}
		return
	}
	if len(tm.F7) > 0 && tm.F7[0].F1 != 0 {
		if lp := s.playersByID[tm.F7[0].F1]; lp != nil {
			s.pushPlayerNoticeLocked(lp, noticeType, now)
		}
	}
}

// truncateUTF16Units truncates valid UTF-8 text so its UTF-16 encoding fits within maxUnits
// (ACV's func_00FF8A90 converts UTF-8 -> UTF-16 into 0x80 / 0x200 code-unit buffers).
func truncateUTF16Units(s string, maxUnits int) []byte {
	s = strings.ToValidUTF8(s, "")
	s = strings.ReplaceAll(s, "\x00", "")
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	if maxUnits <= 0 || s == "" {
		return []byte{}
	}
	var b strings.Builder
	units := 0
	for _, r := range s {
		n := utf16.RuneLen(r)
		if n < 0 {
			continue
		}
		if units+n > maxUnits {
			break
		}
		b.WriteRune(r)
		units += n
	}
	return []byte(b.String())
}

// wrapWelcomeBody wraps long paragraphs at word boundaries so lines stay inside
// ACV's @Welcome text frame (which does not auto-wrap long lines).
func wrapWelcomeBody(s string, maxCols int) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	if maxCols <= 0 {
		return s
	}
	rawLines := strings.Split(s, "\n")
	out := make([]string, 0, len(rawLines))
	for _, line := range rawLines {
		trimmed := strings.TrimRight(line, " \t")
		if len([]rune(trimmed)) <= maxCols {
			out = append(out, trimmed)
			continue
		}
		words := strings.Fields(trimmed)
		if len(words) == 0 {
			out = append(out, "")
			continue
		}
		cur := ""
		curLen := 0
		for _, w := range words {
			wLen := len([]rune(w))
			if curLen == 0 {
				cur = w
				curLen = wLen
			} else if curLen+1+wLen <= maxCols {
				cur += " " + w
				curLen += 1 + wLen
			} else {
				out = append(out, cur)
				cur = w
				curLen = wLen
			}
		}
		if cur != "" {
			out = append(out, cur)
		}
	}
	return strings.Join(out, "\n")
}

// truncateWelcomeTitleUTF16 sanitizes a single-line @Welcome header bar string (F3, 0x80 cap).
func truncateWelcomeTitleUTF16(s string) []byte {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return truncateUTF16Units(strings.TrimSpace(s), maxWelcomeTitleUTF16)
}

func formatAnnouncementTitle(a *AnnouncementBanner) string {
	prefix := "NOTICE"
	switch strings.ToLower(strings.TrimSpace(a.Level)) {
	case "event":
		prefix = "EVENT"
	case "warn", "warning", "alert":
		prefix = "ALERT"
	case "maint", "maintenance":
		prefix = "MAINTENANCE"
	}
	if t := strings.TrimSpace(a.Title); t != "" {
		return fmt.Sprintf("[%s] %s", prefix, t)
	}
	return fmt.Sprintf("[%s] SERVER ANNOUNCEMENT", prefix)
}

func formatAnnouncementBody(a *AnnouncementBanner) string {
	msg := strings.TrimSpace(a.Message)
	if u := strings.TrimSpace(a.URL); u != "" {
		if msg != "" {
			return msg + "\n\nMore info: " + u
		}
		return u
	}
	return msg
}

// loadWelcomeBannerPNG reads an optional operator-supplied PNG from
// <DataDir>/welcome_banners/<id>.png with strict symlink, magic, and size checks.
func (s *Server) loadWelcomeBannerPNG(id uint32) []byte {
	if id == 0 || s.cfg.DataDir == "" {
		return nil
	}
	dir := filepath.Join(s.cfg.DataDir, "welcome_banners")
	p := filepath.Join(dir, fmt.Sprintf("%d.png", id))
	info, err := os.Lstat(p)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil
	}
	if info.Size() <= int64(len(pngSignature)) || info.Size() > maxWelcomePNGBytes {
		return nil
	}
	raw, err := os.ReadFile(p)
	if err != nil || !bytes.HasPrefix(raw, pngSignature) {
		return nil
	}
	return raw
}

// buildWelcomeMessagesLocked constructs up to 8 UTF-8 @Welcome carousel pages (RPC 1093):
//   - Page 1 (when active): Live operator MOTD bridged from announcement.json
//   - Live World War Season & Active World Bosses page
//   - OveredLink World Mode Quick Guide page
//   - Any optional operator PNG banners placed in <DataDir>/welcome_banners/<id>.png
//
// buildWelcomeMessagesCoreLocked builds the in-memory @Welcome pages (MOTD,
// schedule, and OveredLink guide) without performing disk I/O under s.mu.
func (s *Server) buildWelcomeMessagesCoreLocked(now time.Time) []WelcomeMessageInfo {
	pages := make([]WelcomeMessageInfo, 0, maxWelcomePages)

	// 1. Live Operator MOTD (same announcement shown on overed.link & OveredV Launcher).
	if s.cfg.AnnouncementProvider != nil {
		if ann := s.cfg.AnnouncementProvider(); ann != nil && strings.TrimSpace(ann.Message) != "" {
			if ann.ExpiresUnix <= 0 || now.UTC().Unix() < ann.ExpiresUnix {
				pages = append(pages, WelcomeMessageInfo{
					F1: 0, // text-only page; suppresses RPC 1094
					F2: truncateUTF16Units(wrapWelcomeBody(formatAnnouncementBody(ann), 76), maxWelcomeBodyUTF16),
					F3: truncateWelcomeTitleUTF16(formatAnnouncementTitle(ann)),
				})
			}
		}
	}

	// 2. Live World War Season, Weekly Flashpoint & World Bosses status page.
	bosses, _, bossMode := s.bossScheduleAtLocked(now)
	fp := s.flashpointAtLocked(now)
	bossNames := make([]string, 0, len(bosses))
	for _, b := range bosses {
		if b.Active {
			if b.AreaName != "" {
				bossNames = append(bossNames, fmt.Sprintf("%s (%s)", b.Name, b.AreaName))
			} else {
				bossNames = append(bossNames, b.Name)
			}
		}
	}
	totalCatalogBosses := len(s.bossCatalog())
	bossLine := "None currently active"
	switch {
	case bossMode == "finale" && len(bossNames) > 0:
		bossLine = fmt.Sprintf("ALL %d UNLOCKED (Season Finale)", len(bossNames))
	case bossMode == "weekend_surge" && len(bossNames) > 0:
		bossLine = fmt.Sprintf("ALL %d UNLOCKED (Sat-Sun UTC Surge)", len(bossNames))
	case totalCatalogBosses > 0 && len(bossNames) >= totalCatalogBosses:
		bossLine = fmt.Sprintf("ALL %d UNLOCKED", len(bossNames))
	case len(bossNames) > 0:
		bossLine = strings.Join(bossNames, ", ")
		if bossMode == "weekly" && s.cfg.AllBossesWeekend {
			bossLine += " (Mon-Fri; All 5 Sat-Sun UTC)"
		}
	}
	endUTC := time.Unix(s.season.EndUnix, 0).UTC()
	rem := endUTC.Sub(now.UTC())
	if rem < 0 {
		rem = 0
	}
	daysLeft := int(rem.Hours() / 24)
	hoursLeft := int(rem.Hours()) % 24
	var captured int
	for _, tb := range s.territories {
		if tb != nil && tb.OwnerTeamID != 0 {
			captured++
		}
	}
	statusTitle := fmt.Sprintf("OVEREDLINK WORLD MODE - %s", strings.ToUpper(s.season.Name))
	seasonLine := fmt.Sprintf("Season %d resets %s (%dd %dh left).",
		s.season.Number, endUTC.Format("2006-01-02 15:04Z"), daysLeft, hoursLeft)
	flashLine := ""
	if fp.FinaleActive {
		statusTitle = fmt.Sprintf("SEASON %d FINALE - ALL SECTORS OPEN", s.season.Number)
		seasonLine = fmt.Sprintf("SEASON FINALE! Resets %s (%dh left).",
			endUTC.Format("2006-01-02 15:04Z"), int(rem.Hours()))
		flashLine = "Flashpoint: ALL 8 SECTORS OPEN (Final Push)"
	} else if fp.AreaID != 0 {
		if fp.TotalWeeks > 0 {
			flashLine = fmt.Sprintf("Flashpoint (Wk %d/%d): %s %s", fp.Week, fp.TotalWeeks, fp.Code, fp.Name)
		} else {
			flashLine = fmt.Sprintf("Flashpoint: %s %s", fp.Code, fp.Name)
		}
	}
	lines := []string{seasonLine}
	if flashLine != "" {
		lines = append(lines, flashLine)
	}
	lines = append(lines,
		fmt.Sprintf("World Boss: %s", bossLine),
		fmt.Sprintf("Territories: %d / %d | Pilots: %d | Teams: %d", captured, len(s.territories), len(s.players), len(s.teams)),
	)
	statusBody := strings.Join(lines, "\n")
	pages = append(pages, WelcomeMessageInfo{
		F1: 0,
		F2: truncateUTF16Units(wrapWelcomeBody(statusBody, 76), maxWelcomeBodyUTF16),
		F3: truncateWelcomeTitleUTF16(statusTitle),
	})

	// 3. Concise World Mode feature briefing.
	shopNote := "Workshop Shop, Used Arm Units, Weapon Tuning (0/9-9/9), Decals, and Exp. Workshop are live."
	if s.shopCatalog == nil || s.shopCatalog.totalParts == 0 {
		shopNote = "Team Conquest, Mercenaries, and Co-op Sorties are live."
	}
	guideBody := fmt.Sprintf(
		"%s\nTeam Trading (Au & Parts), Territory Defense Customization, Support AI Mercenaries, and Sub-Quest Rewards are enabled.\nLive map & status: https://overed.link",
		shopNote,
	)
	pages = append(pages, WelcomeMessageInfo{
		F1: 0,
		F2: truncateUTF16Units(wrapWelcomeBody(guideBody, 76), maxWelcomeBodyUTF16),
		F3: truncateWelcomeTitleUTF16("WELCOME TO OVEREDLINK"),
	})
	return pages
}

// loadOperatorWelcomeBanners reads optional operator PNG banners and .txt
// sidecars from <DataDir>/welcome_banners without holding s.mu.
func (s *Server) loadOperatorWelcomeBanners(dataDir string, limit int) []WelcomeMessageInfo {
	if dataDir == "" || limit <= 0 {
		return nil
	}
	dir := filepath.Join(dataDir, "welcome_banners")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var ids []uint32
	for _, ent := range entries {
		name := ent.Name()
		if !strings.HasSuffix(strings.ToLower(name), ".png") {
			continue
		}
		stem := strings.TrimSuffix(name, filepath.Ext(name))
		n, err := strconv.ParseUint(stem, 10, 32)
		if err != nil || n == 0 {
			continue
		}
		ids = append(ids, uint32(n))
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	var out []WelcomeMessageInfo
	for _, id := range ids {
		if len(out) >= limit {
			break
		}
		if s.loadWelcomeBannerPNG(id) == nil {
			continue
		}
		title := fmt.Sprintf("SERVER NOTICE #%d", id)
		body := ""
		txtPath := filepath.Join(dir, fmt.Sprintf("%d.txt", id))
		if info, err := os.Lstat(txtPath); err == nil && info.Mode()&os.ModeSymlink == 0 && info.Mode().IsRegular() && info.Size() <= 4096 {
			if rawTxt, err := os.ReadFile(txtPath); err == nil && utf8.Valid(rawTxt) {
				lines := strings.SplitN(strings.TrimSpace(string(rawTxt)), "\n", 2)
				if len(lines) > 0 && strings.TrimSpace(lines[0]) != "" {
					title = strings.TrimSpace(lines[0])
				}
				if len(lines) > 1 {
					body = strings.TrimSpace(lines[1])
				}
			}
		}
		out = append(out, WelcomeMessageInfo{
			F1: id,
			F2: truncateUTF16Units(wrapWelcomeBody(body, 76), maxWelcomeBodyUTF16),
			F3: truncateWelcomeTitleUTF16(title),
		})
	}
	return out
}

func (s *Server) buildWelcomeMessagesLocked(now time.Time) []WelcomeMessageInfo {
	pages := s.buildWelcomeMessagesCoreLocked(now)
	if len(pages) < maxWelcomePages && s.cfg.DataDir != "" {
		pages = append(pages, s.loadOperatorWelcomeBanners(s.cfg.DataDir, maxWelcomePages-len(pages))...)
	}
	if len(pages) > maxWelcomePages {
		pages = pages[:maxWelcomePages]
	}
	return pages
}

func (s *Server) dispatchNotices(ss *session, r RPC, now time.Time) ([]byte, bool, bool) {
	decode := func(m any) bool { return UnmarshalProto(r.Body, m) == nil }
	switch r.ID {
	case 1064: // RequestGetNoticeList -> NoticeList (@SystemMsg)
		var q RequestGetNoticeList
		if !decode(&q) {
			return rpcError(), false, true
		}
		p := s.lookupPlayer(ss.identity)
		if p == nil || (q.F1 != 0 && q.F1 != p.info.F1) {
			return marshalOK(NoticeList{}), false, true
		}
		limit := int(q.F2)
		if limit <= 0 || limit > maxNoticesPerPlayer {
			limit = maxNoticesPerPlayer
		}
		out := make([]Notice, 0, min(len(p.notices), limit))
		for _, n := range p.notices {
			if n.ID <= q.F3 || !validRetailNoticeType(n.Type) {
				continue
			}
			out = append(out, Notice{
				F1: n.ID,
				F2: n.Type,
				F5: dateTimeFrom(time.Unix(n.Unix, 0).UTC()),
			})
			if len(out) >= limit {
				break
			}
		}
		return marshalOK(NoticeList{F1: out}), false, true

	case 1093: // RequestGetWelcomeMessageInfoList -> WelcomeMessageInfoList (@Welcome)
		var q RequestGetWelcomeMessageInfoList
		if !decode(&q) {
			return rpcError(), false, true
		}
		pages := s.buildWelcomeMessagesCoreLocked(now)
		dataDir := s.cfg.DataDir
		if len(pages) < maxWelcomePages && dataDir != "" {
			var extra []WelcomeMessageInfo
			func() {
				s.mu.Unlock()
				defer s.mu.Lock()
				extra = s.loadOperatorWelcomeBanners(dataDir, maxWelcomePages-len(pages))
			}()
			pages = append(pages, extra...)
		}
		if len(pages) > maxWelcomePages {
			pages = pages[:maxWelcomePages]
		}
		return marshalOK(WelcomeMessageInfoList{F1: pages}), false, true

	case 1094: // RequestGetWelcomeMessageImageList -> WelcomeMessageImageList (PNG banners)
		var q RequestGetWelcomeMessageImageList
		if !decode(&q) {
			return rpcError(), false, true
		}
		limit := len(q.F1)
		if limit > maxWelcomeImageReqs {
			limit = maxWelcomeImageReqs
		}
		var ids []uint32
		seen := make(map[uint32]bool, limit)
		for _, id := range q.F1[:limit] {
			if id == 0 || seen[id] {
				continue
			}
			seen[id] = true
			ids = append(ids, id)
		}
		var imgs []WelcomeMessageImage
		if len(ids) > 0 {
			func() {
				s.mu.Unlock()
				defer s.mu.Lock()
				for _, id := range ids {
					if png := s.loadWelcomeBannerPNG(id); len(png) > 0 {
						imgs = append(imgs, WelcomeMessageImage{F1: id, F2: png})
					}
				}
			}()
		}
		return marshalOK(WelcomeMessageImageList{F1: imgs}), false, true

	case 1071, 1072, 1151:
		// Legacy dead v1 welcome APIs (1071/1072) and dead DLC recovery list (1151):
		// return valid empty lists cleanly without unknown-RPC log noise.
		return OKResponse(nil), false, true
	}
	return nil, false, false
}
