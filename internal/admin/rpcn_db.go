// SPDX-License-Identifier: MIT
package admin

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// RPCNStats summarizes the local RPCN sqlite database when configured.
type RPCNStats struct {
	Configured bool   `json:"configured"`
	Available  bool   `json:"available"`
	DBPath     string `json:"db_path,omitempty"`
	Users      int    `json:"users"`
	Verified   int    `json:"verified"`
	Banned     int    `json:"banned"`
	Error      string `json:"error,omitempty"`
}

// RPCNUserView describes an RPCN account (omitting password hashes and email addresses by default).
type RPCNUserView struct {
	Username string `json:"username"`
	Verified bool   `json:"verified"`
	Banned   bool   `json:"banned"`
}

func validCallsignStrict(s string) bool {
	if len(s) < 3 || len(s) > 16 {
		return false
	}
	c0 := s[0]
	if !((c0 >= 'A' && c0 <= 'Z') || (c0 >= 'a' && c0 <= 'z')) {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func validSearchTerm(s string) bool {
	if len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

type rpcnDB struct {
	path string
}

func (db *rpcnDB) runSQL(ctx context.Context, readonly bool, sql string) ([]byte, error) {
	if db == nil || db.path == "" {
		return nil, errors.New("RPCN database not configured (pass -rpcn-db /var/lib/rpcn/db/rpcn.db)")
	}
	if _, err := exec.LookPath("sqlite3"); err != nil {
		return nil, errors.New("sqlite3 CLI not found on PATH")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	args := []string{"-json", "-cmd", ".timeout 3000"}
	if readonly {
		args = append(args, "-readonly")
	}
	args = append(args, db.path, sql)
	cmd := exec.CommandContext(ctx, "sqlite3", args...)
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errBuf.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("sqlite3: %s", msg)
	}
	return out.Bytes(), nil
}

type rpcnUserSchema struct {
	table  string
	idCol  string
	ucol   string
	banCol string
	cols   map[string]bool
}

func (db *rpcnDB) detectUserSchema(ctx context.Context) (rpcnUserSchema, error) {
	// Support both upstream RipleyTom/rpcn ("account": user_id, username, banned)
	// and legacy custom schemas ("users": id, npid/username, ban_status/banned).
	for _, tbl := range []string{"account", "users"} {
		raw, err := db.runSQL(ctx, true, fmt.Sprintf("PRAGMA table_info(%s);", tbl))
		if err != nil {
			return rpcnUserSchema{}, err
		}
		if len(bytes.TrimSpace(raw)) == 0 {
			continue
		}
		var rows []struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(raw, &rows); err != nil {
			return rpcnUserSchema{}, err
		}
		if len(rows) == 0 {
			continue
		}
		cols := make(map[string]bool, len(rows))
		for _, r := range rows {
			cols[strings.ToLower(r.Name)] = true
		}
		ucol := ""
		if cols["npid"] {
			ucol = "npid"
		} else if cols["username"] {
			ucol = "username"
		} else {
			continue
		}
		idCol := ""
		if cols["user_id"] {
			idCol = "user_id"
		} else if cols["id"] {
			idCol = "id"
		}
		banCol := ""
		if cols["banned"] {
			banCol = "banned"
		} else if cols["ban_status"] {
			banCol = "ban_status"
		}
		return rpcnUserSchema{table: tbl, idCol: idCol, ucol: ucol, banCol: banCol, cols: cols}, nil
	}
	return rpcnUserSchema{}, errors.New("neither account nor users table found in RPCN database")
}

func (db *rpcnDB) backupBeforeMutate(ctx context.Context) (string, error) {
	if db == nil || db.path == "" {
		return "", errors.New("RPCN DB not configured")
	}
	if _, err := exec.LookPath("sqlite3"); err != nil {
		return "", errors.New("sqlite3 CLI not found on PATH (required for safe online backup)")
	}
	bakDir := filepath.Join(filepath.Dir(db.path), "backups")
	if err := os.MkdirAll(bakDir, 0700); err != nil {
		// Fallback to a private 0700 temp directory if DB dir is read-only to current user.
		tmpDir, terr := os.MkdirTemp("", "overedlink-rpcn-bak-*")
		if terr != nil {
			return "", fmt.Errorf("create private backup temp dir: %w", terr)
		}
		_ = os.Chmod(tmpDir, 0700)
		bakDir = tmpDir
	}
	var rnd [4]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", err
	}
	dstPath := filepath.Join(bakDir, fmt.Sprintf("rpcn_%s_%s.db.bak",
		time.Now().UTC().Format("20060102_150405"), hex.EncodeToString(rnd[:])))
	// Guard against single quotes inside backup path when passing .backup to sqlite3.
	if strings.ContainsAny(dstPath, "'\r\n") {
		return "", fmt.Errorf("unsafe backup destination path %q", dstPath)
	}
	bctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(bctx, "sqlite3",
		"-cmd", ".timeout 3000",
		db.path,
		fmt.Sprintf(".backup '%s'", dstPath),
	)
	var errBuf bytes.Buffer
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		_ = os.Remove(dstPath)
		msg := strings.TrimSpace(errBuf.String())
		if msg == "" {
			msg = err.Error()
		}
		return "", fmt.Errorf("sqlite3 online backup failed: %s", msg)
	}
	if err := os.Chmod(dstPath, 0600); err != nil {
		_ = os.Remove(dstPath)
		return "", err
	}
	return dstPath, nil
}

func (db *rpcnDB) existingTables(ctx context.Context) map[string]bool {
	out := make(map[string]bool)
	raw, err := db.runSQL(ctx, true, "SELECT name FROM sqlite_master WHERE type='table';")
	if err != nil || len(bytes.TrimSpace(raw)) == 0 {
		return out
	}
	var rows []struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(raw, &rows); err != nil {
		return out
	}
	for _, r := range rows {
		out[strings.ToLower(r.Name)] = true
	}
	return out
}

func (db *rpcnDB) tableHasColumn(ctx context.Context, table, col string) bool {
	raw, err := db.runSQL(ctx, true, fmt.Sprintf("PRAGMA table_info(%s);", table))
	if err != nil || len(bytes.TrimSpace(raw)) == 0 {
		return false
	}
	var rows []struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(raw, &rows); err != nil {
		return false
	}
	for _, r := range rows {
		if strings.EqualFold(r.Name, col) {
			return true
		}
	}
	return false
}

func (db *rpcnDB) hasAccountTimestampTable(ctx context.Context) bool {
	raw, err := db.runSQL(ctx, true, "PRAGMA table_info(account_timestamp);")
	if err != nil || len(bytes.TrimSpace(raw)) == 0 {
		return false
	}
	var rows []struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(raw, &rows); err != nil {
		return false
	}
	hasUser, hasLogin := false, false
	for _, r := range rows {
		switch strings.ToLower(r.Name) {
		case "user_id":
			hasUser = true
		case "last_login":
			hasLogin = true
		}
	}
	return hasUser && hasLogin
}

func (db *rpcnDB) Stats(ctx context.Context) RPCNStats {
	if db == nil || db.path == "" {
		return RPCNStats{Configured: false}
	}
	st := RPCNStats{Configured: true, DBPath: db.path}
	sc, err := db.detectUserSchema(ctx)
	if err != nil {
		st.Error = err.Error()
		return st
	}
	st.Available = true
	hasTS := sc.idCol != "" && db.hasAccountTimestampTable(ctx)
	fromClause := fmt.Sprintf("FROM %s u", sc.table)
	verCond := "1 = 0"
	if hasTS && sc.cols["token"] {
		fromClause = fmt.Sprintf("FROM %s u LEFT JOIN account_timestamp t ON t.user_id = u.%s", sc.table, sc.idCol)
		verCond = "(t.last_login IS NOT NULL OR u.token IS NULL OR u.token = '')"
	} else if hasTS {
		fromClause = fmt.Sprintf("FROM %s u LEFT JOIN account_timestamp t ON t.user_id = u.%s", sc.table, sc.idCol)
		verCond = "t.last_login IS NOT NULL"
	} else if sc.cols["token"] {
		verCond = "(u.token IS NULL OR u.token = '')"
	}
	verExpr := fmt.Sprintf("SUM(CASE WHEN %s THEN 1 ELSE 0 END)", verCond)
	banExpr := "0"
	if sc.banCol != "" {
		banExpr = fmt.Sprintf("SUM(CASE WHEN u.%s != 0 THEN 1 ELSE 0 END)", sc.banCol)
	}
	q := fmt.Sprintf("SELECT COUNT(*) AS total, COALESCE(%s,0) AS verified, COALESCE(%s,0) AS banned %s;", verExpr, banExpr, fromClause)
	raw, err := db.runSQL(ctx, true, q)
	if err != nil {
		st.Error = err.Error()
		return st
	}
	var rows []struct {
		Total    int `json:"total"`
		Verified int `json:"verified"`
		Banned   int `json:"banned"`
	}
	if err := json.Unmarshal(raw, &rows); err == nil && len(rows) > 0 {
		st.Users = rows[0].Total
		st.Verified = rows[0].Verified
		st.Banned = rows[0].Banned
	}
	return st
}

func (db *rpcnDB) ListUsers(ctx context.Context, query string, limit int) ([]RPCNUserView, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	query = strings.TrimSpace(query)
	if !validSearchTerm(query) {
		return nil, errors.New("search query must contain only letters, digits, _ or -")
	}
	sc, err := db.detectUserSchema(ctx)
	if err != nil {
		return nil, err
	}
	hasTS := sc.idCol != "" && db.hasAccountTimestampTable(ctx)
	fromClause := fmt.Sprintf("FROM %s u", sc.table)
	verExpr := "1"
	if hasTS && sc.cols["token"] {
		fromClause = fmt.Sprintf("FROM %s u LEFT JOIN account_timestamp t ON t.user_id = u.%s", sc.table, sc.idCol)
		verExpr = "CASE WHEN (t.last_login IS NOT NULL OR u.token IS NULL OR u.token = '') THEN 1 ELSE 0 END"
	} else if hasTS {
		fromClause = fmt.Sprintf("FROM %s u LEFT JOIN account_timestamp t ON t.user_id = u.%s", sc.table, sc.idCol)
		verExpr = "CASE WHEN t.last_login IS NOT NULL THEN 1 ELSE 0 END"
	} else if sc.cols["token"] {
		verExpr = "CASE WHEN u.token IS NULL OR u.token = '' THEN 1 ELSE 0 END"
	}
	banExpr := "0"
	if sc.banCol != "" {
		banExpr = fmt.Sprintf("CASE WHEN u.%s != 0 THEN 1 ELSE 0 END", sc.banCol)
	}
	where := ""
	if query != "" {
		esc := strings.ReplaceAll(strings.ToLower(query), `\`, `\\`)
		esc = strings.ReplaceAll(esc, `%`, `\%`)
		esc = strings.ReplaceAll(esc, `_`, `\_`)
		where = fmt.Sprintf("WHERE LOWER(u.%s) LIKE '%%%s%%' ESCAPE '\\'", sc.ucol, esc)
	}
	q := fmt.Sprintf("SELECT u.%s AS username, %s AS verified, %s AS banned %s %s ORDER BY LOWER(u.%s) ASC LIMIT %d;",
		sc.ucol, verExpr, banExpr, fromClause, where, sc.ucol, limit)
	raw, err := db.runSQL(ctx, true, q)
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return []RPCNUserView{}, nil
	}
	var rows []struct {
		Username string `json:"username"`
		Verified int    `json:"verified"`
		Banned   int    `json:"banned"`
	}
	if err := json.Unmarshal(raw, &rows); err != nil {
		return nil, err
	}
	out := make([]RPCNUserView, 0, len(rows))
	for _, r := range rows {
		out = append(out, RPCNUserView{
			Username: r.Username,
			Verified: r.Verified != 0,
			Banned:   r.Banned != 0,
		})
	}
	return out, nil
}

func (db *rpcnDB) SetBanned(ctx context.Context, username string, ban bool) (string, error) {
	if !validCallsignStrict(username) {
		return "", fmt.Errorf("invalid callsign %q", username)
	}
	sc, err := db.detectUserSchema(ctx)
	if err != nil {
		return "", err
	}
	if sc.banCol == "" {
		return "", errors.New("this RPCN schema does not expose a banned/ban_status column")
	}
	bak, err := db.backupBeforeMutate(ctx)
	if err != nil {
		return "", fmt.Errorf("aborting ban mutation: %w", err)
	}
	val := 0
	if ban {
		val = 1
	}
	q := fmt.Sprintf("UPDATE %s SET %s = %d WHERE LOWER(%s) = '%s'; SELECT changes() AS n;",
		sc.table, sc.banCol, val, sc.ucol, strings.ToLower(username))
	raw, err := db.runSQL(ctx, false, q)
	if err != nil {
		return bak, err
	}
	var rows []struct {
		N int `json:"n"`
	}
	if err := json.Unmarshal(raw, &rows); err == nil && len(rows) > 0 && rows[0].N == 0 {
		return bak, fmt.Errorf("RPCN user %q not found", username)
	}
	return bak, nil
}

func (db *rpcnDB) DeleteUser(ctx context.Context, username string) (string, error) {
	if !validCallsignStrict(username) {
		return "", fmt.Errorf("invalid callsign %q", username)
	}
	sc, err := db.detectUserSchema(ctx)
	if err != nil {
		return "", err
	}
	bak, err := db.backupBeforeMutate(ctx)
	if err != nil {
		return "", fmt.Errorf("aborting delete mutation: %w", err)
	}
	lowerUser := strings.ToLower(username)
	var stmts []string
	stmts = append(stmts, "PRAGMA foreign_keys = ON;", "BEGIN IMMEDIATE;")
	if sc.idCol != "" {
		tables := db.existingTables(ctx)
		idSubq := fmt.Sprintf("SELECT %s FROM %s WHERE LOWER(%s) = '%s'", sc.idCol, sc.table, sc.ucol, lowerUser)
		// Clean upstream RipleyTom/rpcn dependent tables (including non-cascading author_id refs)
		// as well as legacy custom table names if present.
		depSpecs := []struct {
			tbl  string
			cols []string
		}{
			{"account_timestamp", []string{"user_id"}},
			{"friendship", []string{"user_id_1", "user_id_2"}},
			{"tus_var", []string{"owner_id", "author_id"}},
			{"tus_data", []string{"owner_id", "author_id"}},
			{"score", []string{"user_id"}},
			{"user_trophies", []string{"user_id"}},
			{"friends", []string{"user_id", "friend_id", "from_id", "to_id", "id_a", "id_b"}},
			{"friend_requests", []string{"user_id", "from_id", "to_id"}},
			{"blocks", []string{"user_id", "blocked_id"}},
			{"user_blocks", []string{"user_id", "blocked_id"}},
		}
		for _, ds := range depSpecs {
			if !tables[ds.tbl] {
				continue
			}
			for _, refCol := range ds.cols {
				if db.tableHasColumn(ctx, ds.tbl, refCol) {
					stmts = append(stmts, fmt.Sprintf("DELETE FROM %s WHERE %s IN (%s);", ds.tbl, refCol, idSubq))
				}
			}
		}
	}
	stmts = append(stmts, fmt.Sprintf("DELETE FROM %s WHERE LOWER(%s) = '%s';", sc.table, sc.ucol, lowerUser))
	stmts = append(stmts, "SELECT changes() AS n;")
	stmts = append(stmts, "COMMIT;")
	raw, err := db.runSQL(ctx, false, strings.Join(stmts, " "))
	if err != nil {
		return bak, err
	}
	var rows []struct {
		N int `json:"n"`
	}
	if err := json.Unmarshal(raw, &rows); err == nil && len(rows) > 0 && rows[0].N == 0 {
		return bak, fmt.Errorf("RPCN user %q not found", username)
	}
	return bak, nil
}
