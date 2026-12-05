package main

import (
	"encoding/binary"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20"
)

// 導出アルゴリズムの定数。変えると既存のパスワードがすべて変わるため変更禁止
const (
	saltPrefix   = "genpw/v1"
	argonTime    = 3
	argonMemory  = 64 * 1024 // KiB 単位なので 64MiB
	argonThreads = 4
	seedSize     = chacha20.KeySize
)

// 文字種ごとの文字集合と、長さ・記号の既定値
const (
	lowerChars     = "abcdefghijklmnopqrstuvwxyz"
	upperChars     = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	digitChars     = "0123456789"
	defaultSymbols = "!#$%&*+-=?@^_"
	defaultLength  = 20
	minLength      = 4
	maxLength      = 128
)

// format は出力パスワードの書式設定
type format struct {
	length  int    // 文字数
	upper   bool   // 大文字を使うかどうか
	symbols string // 使う記号。空なら記号なし
	numeric bool   // 数字だけを使うかどうか。真なら upper と symbols は無視
}

// classes は書式設定で有効な文字種の一覧を固定順で返却
func (f format) classes() []string {
	if f.numeric {
		return []string{digitChars}
	}
	sets := []string{lowerChars}
	if f.upper {
		sets = append(sets, upperChars)
	}
	sets = append(sets, digitChars)
	if f.symbols != "" {
		sets = append(sets, f.symbols)
	}
	return sets
}

// buildSalt はサービス名・アカウント・リビジョンから Argon2id の salt を組み立て
//
// 各フィールドに長さを前置し、("ab","c") と ("a","bc") のような境界のずれで salt が衝突するのを防止
func buildSalt(service, account string, revision uint32) []byte {
	salt := []byte(saltPrefix)
	salt = binary.BigEndian.AppendUint32(salt, uint32(len(service)))
	salt = append(salt, service...)
	salt = binary.BigEndian.AppendUint32(salt, uint32(len(account)))
	salt = append(salt, account...)
	return binary.BigEndian.AppendUint32(salt, revision)
}

// deriveSeed はマスターパスワードと各素材から Argon2id で32バイトの seed を導出
func deriveSeed(master []byte, service, account string, revision uint32) []byte {
	return argon2.IDKey(master, buildSalt(service, account, revision), argonTime, argonMemory, argonThreads, seedSize)
}

// generate は seed から書式設定に沿ったパスワードを決定的に生成
//
// seed を鍵とする ChaCha20 の鍵ストリームを乱数列として使用。
// math/rand/v2 を使わないのは、Go の版で IntN 等の実装が変わると出力も変わり、決定性を保てないため
func generate(seed []byte, f format) string {
	sets := f.classes()
	alphabet := strings.Join(sets, "")
	n := len(alphabet)
	// 256 を n で割り切れる範囲だけ使い、剰余による偏りを排除
	limit := 256 - 256%n

	// seed は常に32バイトで nonce も固定長のため、ここでのエラーはプログラムの誤りのみ
	stream, err := chacha20.NewUnauthenticatedCipher(seed, make([]byte, chacha20.NonceSize))
	if err != nil {
		panic(err)
	}
	b := make([]byte, 1)
	nextIndex := func() int {
		for {
			b[0] = 0
			stream.XORKeyStream(b, b)
			if int(b[0]) < limit {
				return int(b[0]) % n
			}
		}
	}

	out := make([]byte, f.length)
	// 全文字種を含むまで乱数列の続きで作り直し。乱数列が決定的なので結果も決定的
	for {
		for i := range out {
			out[i] = alphabet[nextIndex()]
		}
		if containsAll(string(out), sets) {
			return string(out)
		}
	}
}

// containsAll は s が各文字集合の文字を1つ以上含むかどうか判定
func containsAll(s string, sets []string) bool {
	for _, set := range sets {
		if !strings.ContainsAny(s, set) {
			return false
		}
	}
	return true
}
