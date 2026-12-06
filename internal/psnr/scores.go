// SPDX-License-Identifier: MIT
package psnr

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

type score struct {
	Name    string `json:"name"`
	Value   int64  `json:"score"`
	Comment string `json:"comment"`
	When    uint64 `json:"when"`
}
type board struct {
	Order   byte             `json:"order"`
	Entries map[string]score `json:"entries"`
}

func (s *Server) loadScores() error {
	b, err := os.ReadFile(filepath.Join(s.cfg.DataDir, "scores.json"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return errors.New("cannot read scores")
	}
	if len(b) > 16<<20 || json.Unmarshal(b, &s.scores) != nil || s.scores == nil {
		return errors.New("invalid scores file")
	}
	for _, v := range s.scores {
		if v == nil || v.Entries == nil || v.Order > 1 {
			return errors.New("invalid score board")
		}
		for _, e := range v.Entries {
			if len(e.Name) > 16 || len(e.Comment) > 63 {
				return errors.New("invalid score entry")
			}
		}
	}
	return nil
}
func (s *Server) persist() error {
	if s.cfg.DataDir == "" {
		return nil
	}
	b, err := json.Marshal(s.scores)
	if err != nil {
		return err
	}
	if len(b) > 16<<20 {
		return errors.New("scores limit")
	}
	f, err := os.CreateTemp(s.cfg.DataDir, ".scores-*")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	if _, err = f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(name, filepath.Join(s.cfg.DataDir, "scores.json")); err != nil {
		return err
	}
	dir, err := os.Open(s.cfg.DataDir)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
func ordered(b *board) []score {
	out := make([]score, 0)
	if b == nil {
		return out
	}
	for _, e := range b.Entries {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		a, c := out[i], out[j]
		if a.Value == c.Value {
			if a.When == c.When {
				return a.Name < c.Name
			}
			return a.When < c.When
		}
		if b.Order == 1 {
			return a.Value < c.Value
		}
		return a.Value > c.Value
	})
	return out
}
func rankEntry(e *enc, v score, rank uint32) {
	e.n32(rank)
	e.fixed(v.Name, 16)
	e.n64(uint64(v.Value))
	e.blob([]byte(v.Comment))
	e.n64(v.When)
}
func (s *Server) scoreRequest(c *client, t byte, req uint32, p []byte) {
	d := dec{b: p}
	id := d.n32()
	key := c.title + ":" + strconv.FormatUint(uint64(id), 10)
	b := s.scores[key]
	fail := func(n uint32) { s.send(c, Error, req, code(n)) }
	if t == RecordScore {
		if s.cfg.Unranked {
			fail(ERefused)
			return
		}
		order := d.b8()
		value := int64(d.n64())
		comment := d.blob()
		if !d.done() || order > 1 || len(comment) > 63 {
			fail(EBadRequest)
			return
		}
		if b != nil && b.Order != order {
			fail(EBadRequest)
			return
		}
		if b == nil {
			if len(s.scores) >= 1024 {
				fail(ELimit)
				return
			}
			b = &board{Order: order, Entries: make(map[string]score)}
			s.scores[key] = b
		}
		old, exists := b.Entries[c.name]
		if !exists && len(b.Entries) >= 10000 {
			fail(ELimit)
			return
		}
		better := !exists || (order == 0 && value > old.Value) || (order == 1 && value < old.Value)
		if better {
			b.Entries[c.name] = score{Name: c.name, Value: value, Comment: string(comment), When: uint64(time.Now().Unix())}
			if err := s.persist(); err != nil {
				if exists {
					b.Entries[c.name] = old
				} else {
					delete(b.Entries, c.name)
				}
				if len(b.Entries) == 0 {
					delete(s.scores, key)
				}
				fail(ELimit)
				return
			}
		}
		for i, v := range ordered(b) {
			if v.Name == c.name {
				s.send(c, ScoreRecorded, req, code(uint32(i+1)))
				return
			}
		}
	}
	all := ordered(b)
	if s.cfg.Unranked {
		all = nil
	}
	var entries enc
	count := 0
	if t == GetRanking {
		start, n := d.n32(), d.n16()
		if !d.done() || start == 0 || n > 100 {
			fail(EBadRequest)
			return
		}
		for i := uint64(start) - 1; i < uint64(len(all)) && count < int(n); i++ {
			rankEntry(&entries, all[i], uint32(i+1))
			count++
		}
	} else {
		n := int(d.n16())
		if n > 100 || len(d.b) != n*16 || d.bad {
			fail(EBadRequest)
			return
		}
		for i := 0; i < n; i++ {
			name := strings.TrimRight(string(d.take(16)), "\x00")
			v := score{Name: name}
			rank := uint32(0)
			for j, e := range all {
				if e.Name == name {
					v = e
					rank = uint32(j + 1)
					break
				}
			}
			rankEntry(&entries, v, rank)
			count++
		}
	}
	var e enc
	e.n32(uint32(len(all)))
	e.n16(uint16(count))
	e.raw(entries)
	s.send(c, Ranking, req, e)
}
