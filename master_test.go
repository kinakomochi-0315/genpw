package main

import (
	"os"
	"path/filepath"
	"testing"
)

// TestVerifierRoundTrip は登録したパスワードだけが照合に通ることの確認
func TestVerifierRoundTrip(t *testing.T) {
	data, err := newVerifier([]byte("correct horse"))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		master string
		want   bool
	}{
		{"correct horse", true},
		{"correct horsf", false},
		{"", false},
	} {
		got, err := checkVerifier(data, []byte(c.master))
		if err != nil || got != c.want {
			t.Errorf("master=%q: got %v, %v, want %v", c.master, got, err, c.want)
		}
	}
}

// TestVerifierBroken は壊れた検証値を照合せずにエラーとすることの確認
func TestVerifierBroken(t *testing.T) {
	salt := "00112233445566778899aabbccddeeff"
	hash := salt + salt
	for _, data := range []string{
		"",
		verifierPrefix + " " + salt,                     // 要素数不足
		"genpw-verifier/v0 " + salt + " " + hash,        // 版違い
		verifierPrefix + " zz " + hash,                  // 不正な hex
		verifierPrefix + " " + salt + " " + salt,        // hash の長さ不足
		verifierPrefix + " " + salt + " " + hash + " x", // 要素過多
	} {
		if _, err := checkVerifier([]byte(data), []byte("x")); err == nil {
			t.Errorf("%q: エラーにならない", data)
		}
	}
}

// TestVerifierFile は保存と読み込みの往復、権限、未登録時の扱いの確認
func TestVerifierFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "genpw", "master")
	if data, err := loadVerifier(path); data != nil || err != nil {
		t.Fatalf("未登録: got %q, %v", data, err)
	}
	if err := saveVerifier(path, []byte("abc")); err != nil {
		t.Fatal(err)
	}
	data, err := loadVerifier(path)
	if err != nil || string(data) != "abc" {
		t.Fatalf("got %q, %v", data, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("権限: got %o, want 600", perm)
	}
}
