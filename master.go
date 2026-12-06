package main

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"golang.org/x/crypto/argon2"
)

// 検証値ファイルの書式の定数
const (
	verifierPrefix   = "genpw-verifier/v1" // ファイル先頭の版。書式を変えたときの判別用
	verifierSaltSize = 16
	verifierHashSize = 32
)

// errBrokenVerifier は検証値ファイルが読めないときのエラー
var errBrokenVerifier = errors.New("マスターパスワードの検証値ファイルが壊れています。--reset-master で再登録してください")

// masterPath は検証値ファイルの保存先パスを返却
func masterPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("設定ディレクトリが見つかりません: %w", err)
	}
	return filepath.Join(dir, "genpw", "master"), nil
}

// hashVerifier は検証用の salt とマスターパスワードから Argon2id でハッシュを計算
//
// 生成用と同じ強度にし、ファイル漏洩時の総当たりの手間を生成済みパスワード漏洩時と同等に保持。
// salt に verifierPrefix を前置し、生成用 salt（genpw/v1 始まり）と領域を分離
func hashVerifier(master, salt []byte) []byte {
	s := append([]byte(verifierPrefix), salt...)
	return argon2.IDKey(master, s, argonTime, argonMemory, argonThreads, verifierHashSize)
}

// newVerifier はマスターパスワードから、ファイルに保存する検証値を作成
//
// 書式は「版 salt(hex) hash(hex)」の1行
func newVerifier(master []byte) ([]byte, error) {
	salt := make([]byte, verifierSaltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("乱数の生成に失敗しました: %w", err)
	}
	return fmt.Appendf(nil, "%s %x %x\n", verifierPrefix, salt, hashVerifier(master, salt)), nil
}

// checkVerifier はマスターパスワードが保存済みの検証値と一致するか判定
func checkVerifier(data, master []byte) (bool, error) {
	fields := bytes.Fields(data)
	if len(fields) != 3 || string(fields[0]) != verifierPrefix {
		return false, errBrokenVerifier
	}
	salt, err1 := hex.DecodeString(string(fields[1]))
	want, err2 := hex.DecodeString(string(fields[2]))
	if err1 != nil || err2 != nil || len(salt) != verifierSaltSize || len(want) != verifierHashSize {
		return false, errBrokenVerifier
	}
	// 比較時間から一致した長さを推測されないよう、定数時間で比較
	return subtle.ConstantTimeCompare(hashVerifier(master, salt), want) == 1, nil
}

// loadVerifier は検証値ファイルの読み込み。未登録（ファイルなし）なら nil を返却
func loadVerifier(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("検証値ファイルの読み込みに失敗しました: %w", err)
	}
	return data, nil
}

// saveVerifier は検証値ファイルを本人だけが読み書きできる権限で保存
func saveVerifier(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("設定ディレクトリの作成に失敗しました: %w", err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("検証値ファイルの保存に失敗しました: %w", err)
	}
	return nil
}
