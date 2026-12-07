// SPDX-License-Identifier: MIT
package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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

func (db *rpcnDB) detectUserColumns(ctx context.Context) (map[string]bool, error) {
	raw, err := db.runSQL(ctx, true, "PRAGMA table_info(users);")
	if err != nil {
		return nil, err
	}
	var rows []struct {
		Name string `json:"name"`
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, errors.New("users table not found in RPCN database")
	}
	if err := json.Unmarshal(raw, &rows); err != nil {
		return nil, err
	}
	cols := make(map[string]bool, len(rows))
	for _, r := range rows {
		cols[strings.ToLower(r.Name)] = true
	}
	if !cols["npid"] && !cols["username"] {
		return nil, errors.New("unexpected RPCN users table schema")
	}
	return cols, nil
}

func userColName(cols map[string]bool) string {
	if cols["npid"] {
		return "npid"
	}
	return "username"
}

func (db *rpcnDB) backupBeforeMutate() (string, error) {
	if db == nil || db.path == "" {
		return "", errors.New("RPCN DB not configured")
	}
	src, err := os.Open(db.path)
	if err != nil {
		return "", err
	}
	defer src.Close()
	bakDir := filepath.Join(filepath.Dir(db.path), "backups")
	if err := os.MkdirAll(bakDir, 0700); err != nil {
		// Fallback to OS temp if DB dir is read-only to current user.
		bakDir = os.TempDir()
	}
	dstPath := filepath.Join(bakDir, fmt.Sprintf("rpcn_%s.db.bak", time.Now().UTC().Format("20060102_150405")))
	dst, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return "", err
	}
	if _, err := io.Copy(dst, src); err != nil {
		_ = dst.Close()
		_ = os.Remove(dstPath)
		return "", err
	}
	if err := dst.Sync(); err != nil {
		_ = dst.Close()
		return "", err
	}
	return dstPath, dst.Close()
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
	cols, err := db.detectUserColumns(ctx)
	if err != nil {
		st.Error = err.Error()
		return st
	}
	st.Available = true
	hasTS := cols["id"] && db.hasAccountTimestampTable(ctx)
	fromClause := "FROM users u"
	verCond := "1 = 0"
	if hasTS && cols["token"] {
		fromClause = "FROM users u LEFT JOIN account_timestamp t ON t.user_id = u.id"
		verCond = "(t.last_login IS NOT NULL OR u.token IS NULL OR u.token = '')"
	} else if hasTS {
		fromClause = "FROM users u LEFT JOIN account_timestamp t ON t.user_id = u.id"
		verCond = "t.last_login IS NOT NULL"
	} else if cols["token"] {
		verCond = "(u.token IS NULL OR u.token = '')"
	}
	verExpr := fmt.Sprintf("SUM(CASE WHEN %s THEN 1 ELSE 0 END)", verCond)
	banExpr := "0"
	if cols["ban_status"] {
		banExpr = "SUM(CASE WHEN u.ban_status != 0 THEN 1 ELSE 0 END)"
	} else if cols["banned"] {
		banExpr = "SUM(CASE WHEN u.banned != 0 THEN 1 ELSE 0 END)"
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
	cols, err := db.detectUserColumns(ctx)
	if err != nil {
		return nil, err
	}
	ucol := userColName(cols)
	hasTS := cols["id"] && db.hasAccountTimestampTable(ctx)
	fromClause := "FROM users u"
	verExpr := "1"
	if hasTS && cols["token"] {
		fromClause = "FROM users u LEFT JOIN account_timestamp t ON t.user_id = u.id"
		verExpr = "CASE WHEN (t.last_login IS NOT NULL OR u.token IS NULL OR u.token = '') THEN 1 ELSE 0 END"
	} else if hasTS {
		fromClause = "FROM users u LEFT JOIN account_timestamp t ON t.user_id = u.id"
		verExpr = "CASE WHEN t.last_login IS NOT NULL THEN 1 ELSE 0 END"
	} else if cols["token"] {
		verExpr = "CASE WHEN u.token IS NULL OR u.token = '' THEN 1 ELSE 0 END"
	}
	banExpr := "0"
	if cols["ban_status"] {
		banExpr = "CASE WHEN u.ban_status != 0 THEN 1 ELSE 0 END"
	} else if cols["banned"] {
		banExpr = "CASE WHEN u.banned != 0 THEN 1 ELSE 0 END"
	}
	where := ""
	if query != "" {
		where = fmt.Sprintf("WHERE LOWER(u.%s) LIKE '%%%s%%'", ucol, strings.ToLower(query))
	}
	q := fmt.Sprintf("SELECT u.%s AS username, %s AS verified, %s AS banned %s %s ORDER BY LOWER(u.%s) ASC LIMIT %d;",
		ucol, verExpr, banExpr, fromClause, where, ucol, limit)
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
	cols, err := db.detectUserColumns(ctx)
	if err != nil {
		return "", err
	}
	ucol := userColName(cols)
	banCol := ""
	if cols["ban_status"] {
		banCol = "ban_status"
	} else if cols["banned"] {
		banCol = "banned"
	} else {
		return "", errors.New("this RPCN schema does not expose a ban_status/banned column")
	}
	bak, _ := db.backupBeforeMutate()
	val := 0
	if ban {
		val = 1
	}
	q := fmt.Sprintf("UPDATE users SET %s = %d WHERE LOWER(%s) = '%s'; SELECT changes() AS n;",
		banCol, val, ucol, strings.ToLower(username))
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
	cols, err := db.detectUserColumns(ctx)
	if err != nil {
		return "", err
	}
	ucol := userColName(cols)
	bak, _ := db.backupBeforeMutate()
	q := fmt.Sprintf("DELETE FROM users WHERE LOWER(%s) = '%s'; SELECT changes() AS n;",
		ucol, strings.ToLower(username))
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
