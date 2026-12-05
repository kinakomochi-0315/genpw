package main

import (
	"bytes"
	"strings"
	"testing"
)

// defaultFormat はテストで使う既定の書式設定
var defaultFormat = format{length: defaultLength, upper: true, symbols: defaultSymbols}

// TestGolden は導出アルゴリズムの意図しない変更を検知するための固定値テスト
//
// この値が変わると、利用者の既存パスワードがすべて変わることを意味する
func TestGolden(t *testing.T) {
	cases := []struct {
		account  string
		revision uint32
		f        format
		want     string
	}{
		{"", 1, defaultFormat, "O*30L9LcYKB@XPn!C+gD"},
		{"alice@example.com", 2, defaultFormat, "yeToM_FL=DZDB!-^Ha7l"},
		{"alice@example.com", 2, format{length: 12, upper: false, symbols: ""}, "4kjuffbb86v6"},
		{"alice@example.com", 2, format{length: 6, numeric: true}, "445439"},
	}
	for _, c := range cases {
		got := generate(deriveSeed([]byte("correct horse"), "github", c.account, c.revision), c.f)
		if got != c.want {
			t.Errorf("account=%q revision=%d f=%+v: got %q, want %q", c.account, c.revision, c.f, got, c.want)
		}
	}
}

// TestSaltDistinct は素材のどれか1つが変われば salt も変わることの確認
func TestSaltDistinct(t *testing.T) {
	base := buildSalt("ab", "c", 1)
	for _, other := range [][]byte{
		buildSalt("a", "bc", 1), // 境界のずれ
		buildSalt("ab", "c", 2),
		buildSalt("ab", "", 1),
		buildSalt("abc", "", 1),
	} {
		if bytes.Equal(base, other) {
			t.Errorf("salt が衝突: %q", other)
		}
	}
}

// TestGenerateClasses は書式設定ごとに、全文字種を含み集合外の文字を含まないことの確認
//
// Argon2 を通さず seed を直接与えて、多数の組み合わせを短時間で検査
func TestGenerateClasses(t *testing.T) {
	formats := []format{
		defaultFormat,
		{upper: false, symbols: defaultSymbols},
		{upper: true, symbols: ""},
		{upper: false, symbols: ""},
		{upper: true, symbols: "_-"},
		{numeric: true},
	}
	seed := make([]byte, seedSize)
	for _, f := range formats {
		for length := len(f.classes()); length <= maxLength; length++ {
			f.length = length
			seed[0], seed[1] = byte(length), byte(len(f.classes()))
			pw := generate(seed, f)
			if len(pw) != length {
				t.Fatalf("%+v: 長さ %d", f, len(pw))
			}
			sets := f.classes()
			if !containsAll(pw, sets) {
				t.Errorf("%+v: 文字種が欠落 %q", f, pw)
			}
			if strings.Trim(pw, strings.Join(sets, "")) != "" {
				t.Errorf("%+v: 集合外の文字 %q", f, pw)
			}
			if pw != generate(seed, f) {
				t.Errorf("%+v: 非決定的", f)
			}
		}
	}
}

// TestResolveService は -s と位置引数の組み合わせごとのサービス名決定の確認
func TestResolveService(t *testing.T) {
	cases := []struct {
		flagValue string
		flagSet   bool
		args      []string
		want      string
		wantErr   bool
	}{
		{"", false, []string{"google"}, "google", false},   // 位置引数だけ
		{"google", true, nil, "google", false},             // -s だけ
		{"google", true, []string{"github"}, "", true},     // 両方
		{"", false, []string{"google", "alice"}, "", true}, // 位置引数が2つ
		{"", false, nil, "", false},                        // どちらもなし（validate で拒否）
	}
	for _, c := range cases {
		got, err := resolveService(c.flagValue, c.flagSet, c.args)
		if got != c.want || (err != nil) != c.wantErr {
			t.Errorf("%+v: got (%q, %v)", c, got, err)
		}
	}
}

// TestValidate は不正な入力がエラーになり、正しい入力が通ることの確認
func TestValidate(t *testing.T) {
	ok := func(s, a string, r uint32, f format) {
		t.Helper()
		if err := validate(s, a, r, f); err != nil {
			t.Errorf("想定外のエラー (%q,%q,%d,%+v): %v", s, a, r, f, err)
		}
	}
	ng := func(s, a string, r uint32, f format) {
		t.Helper()
		if err := validate(s, a, r, f); err == nil {
			t.Errorf("エラーにならない (%q,%q,%d,%+v)", s, a, r, f)
		}
	}
	short := func(n int) format { return format{length: n, upper: true, symbols: defaultSymbols} }

	ok("github", "", 1, defaultFormat)
	ok("x1", "Alice.B+tag@example.com", 3, defaultFormat)
	ok("a", "", 1, short(minLength))
	ok("a", "", 1, short(maxLength))
	ok("a", "", 1, format{length: minLength, numeric: true})

	ng("", "", 1, defaultFormat)
	ng("GitHub", "", 1, defaultFormat)
	ng("my-site", "", 1, defaultFormat)
	ng("a", "has space", 1, defaultFormat)
	ng("a", "日本語", 1, defaultFormat)
	ng("a", "", 0, defaultFormat)
	ng("a", "", 1, short(minLength-1))
	ng("a", "", 1, short(maxLength+1))
	ng("a", "", 1, format{length: minLength - 1, numeric: true})
	ng("a", "", 1, format{length: 20, upper: true, symbols: "!a"})
	ng("a", "", 1, format{length: 20, upper: true, symbols: "! "})
	ng("a", "", 1, format{length: 20, upper: true, symbols: "!!"})
}
