// SPDX-License-Identifier: MIT
package admin

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestAdminTokenFileRejectsGroupOrWorldReadable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX mode bits not enforced on Windows")
	}
	dir := t.TempDir()
	tokPath := filepath.Join(dir, "admin.token")
	if err := os.WriteFile(tokPath, []byte(strings.Repeat("a", 64)+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateToken(tokPath); err == nil {
		t.Fatal("expected loadOrCreateToken to reject 0644 token file")
	}
	if err := os.Chmod(tokPath, 0600); err != nil {
		t.Fatal(err)
	}
	tok, err := loadOrCreateToken(tokPath)
	if err != nil || len(tok) != 64 {
		t.Fatalf("expected 0600 token file to load cleanly, got err=%v len=%d", err, len(tok))
	}
}

func TestRPCNDBOnlineBackupAndTransactionalDelete(t *testing.T) {
	if _, err := exec.LookPath("sqlite3"); err != nil {
		t.Skip("sqlite3 CLI not installed in test environment")
	}
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "rpcn.db")
	// Exact upstream RipleyTom/rpcn @ 7a3c3c4 SQLite schema DDL.
	initSQL := `
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;
CREATE TABLE account (
	user_id INTEGER PRIMARY KEY AUTOINCREMENT,
	username TEXT NOT NULL,
	token TEXT NOT NULL,
	banned BOOL NOT NULL,
	UNIQUE(username COLLATE NOCASE)
);
CREATE TABLE account_timestamp (
	user_id UNSIGNED BIGINT NOT NULL,
	creation UNSIGNED INTEGER NOT NULL,
	last_login UNSIGNED INTEGER,
	PRIMARY KEY(user_id),
	FOREIGN KEY(user_id) REFERENCES account(user_id) ON DELETE CASCADE
);
CREATE TABLE friendship (
	user_id_1 UNSIGNED BIGINT NOT NULL,
	user_id_2 UNSIGNED BIGINT NOT NULL,
	status_user_1 UNSIGNED TINYINT NOT NULL,
	status_user_2 UNSIGNED TINYINT NOT NULL,
	PRIMARY KEY(user_id_1, user_id_2),
	FOREIGN KEY(user_id_1) REFERENCES account(user_id) ON DELETE CASCADE,
	FOREIGN KEY(user_id_2) REFERENCES account(user_id) ON DELETE CASCADE,
	CHECK(user_id_1 < user_id_2)
);
CREATE TABLE tus_var (
	owner_id UNSIGNED BIGINT NOT NULL,
	communication_id TEXT NOT NULL,
	slot_id INTEGER NOT NULL,
	var_value BIGINT NOT NULL,
	timestamp UNSIGNED BIGINT NOT NULL,
	author_id UNSIGNED BIGINT NOT NULL,
	PRIMARY KEY (owner_id, communication_id, slot_id),
	FOREIGN KEY(owner_id) REFERENCES account(user_id) ON DELETE CASCADE,
	FOREIGN KEY(author_id) REFERENCES account(user_id)
);
INSERT INTO account (user_id, username, token, banned) VALUES (1, 'Alice', 'tok1', 0), (2, 'Bob', 'tok2', 0);
INSERT INTO account_timestamp (user_id, creation, last_login) VALUES (1, 1700000000, 1700000010), (2, 1700000000, NULL);
INSERT INTO friendship (user_id_1, user_id_2, status_user_1, status_user_2) VALUES (1, 2, 1, 1);
INSERT INTO tus_var (owner_id, communication_id, slot_id, var_value, timestamp, author_id) VALUES (2, 'NPWR03050_00', 0, 99, 1700000000, 1);
`
	if out, err := exec.Command("sqlite3", dbPath, initSQL).CombinedOutput(); err != nil {
		t.Fatalf("sqlite3 init failed: %v (%s)", err, string(out))
	}

	db := &rpcnDB{path: dbPath}
	ctx := context.Background()

	// Verify Stats & ListUsers work against real RipleyTom/rpcn account schema.
	st := db.Stats(ctx)
	if !st.Available || st.Users != 2 || st.Verified != 1 || st.Banned != 0 {
		t.Fatalf("unexpected RPCNStats: %+v", st)
	}
	list, err := db.ListUsers(ctx, "ali", 10)
	if err != nil || len(list) != 1 || list[0].Username != "Alice" || !list[0].Verified {
		t.Fatalf("unexpected ListUsers: %+v err=%v", list, err)
	}

	bak1, err := db.SetBanned(ctx, "Alice", true)
	if err != nil {
		t.Fatalf("SetBanned failed: %v", err)
	}
	if bak1 == "" {
		t.Fatal("expected backup path from SetBanned")
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(bak1)
		if err != nil || fi.Mode().Perm() != 0600 {
			t.Fatalf("expected backup mode 0600, err=%v mode=%o", err, fi.Mode().Perm())
		}
	}

	// DeleteUser must cleanly remove Alice even with a non-cascading tus_var.author_id FK reference!
	bak2, err := db.DeleteUser(ctx, "Alice")
	if err != nil {
		t.Fatalf("DeleteUser failed: %v", err)
	}
	if bak2 == bak1 {
		t.Fatalf("expected unique backup filenames within same second, got %q twice", bak1)
	}

	raw, err := db.runSQL(ctx, true, "SELECT COUNT(*) AS n FROM friendship WHERE user_id_1=1 OR user_id_2=1;")
	if err != nil || !strings.Contains(string(raw), `"n":0`) {
		t.Fatalf("expected friendship rows for Alice deleted, got %s (err=%v)", string(raw), err)
	}
	raw, err = db.runSQL(ctx, true, "SELECT COUNT(*) AS n FROM account_timestamp WHERE user_id=1;")
	if err != nil || !strings.Contains(string(raw), `"n":0`) {
		t.Fatalf("expected account_timestamp row for Alice deleted, got %s (err=%v)", string(raw), err)
	}

	// Verify online backup snapshot (bak2) is a valid SQLite DB preserving Alice pre-delete!
	out, err := exec.Command("sqlite3", bak2, "SELECT username, banned FROM account WHERE user_id=1;").CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "Alice|1" {
		t.Fatalf("online backup snapshot invalid or missing WAL state: %q err=%v", string(out), err)
	}
}
