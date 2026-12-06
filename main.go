// genpw はマスターパスワードとサービス名などから、Argon2id で決定的にパスワードを生成する CLI
package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/atotto/clipboard"
	"github.com/spf13/pflag"
	"golang.org/x/term"
)

// サービス名に許す文字の規則
var serviceRe = regexp.MustCompile(`^[a-z0-9]+$`)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "genpw:", err)
		os.Exit(1)
	}
}

// run は引数の解析からパスワードの出力までの一連の処理
func run() error {
	var (
		service, account, symbols   string
		revision                    uint32
		length                      int
		noSymbols, noUpper, copyOut bool
		numeric, resetMaster        bool
	)
	pflag.Usage = func() {
		fmt.Fprintln(os.Stderr, "使い方: genpw [オプション] <サービス名>")
		fmt.Fprintln(os.Stderr, "        genpw --reset-master")
		pflag.PrintDefaults()
	}
	pflag.StringVarP(&service, "service", "s", "", "サービス名（英数小文字）。位置引数でも指定可")
	pflag.StringVarP(&account, "account", "a", "", "アカウント（空白を除くASCII文字）")
	pflag.Uint32VarP(&revision, "revision", "r", 1, "リビジョン番号（1以上）")
	pflag.IntVarP(&length, "length", "l", defaultLength, fmt.Sprintf("パスワードの長さ（%d〜%d）", minLength, maxLength))
	pflag.BoolVar(&noSymbols, "no-symbols", false, "記号を使わない")
	pflag.StringVar(&symbols, "symbols", defaultSymbols, "使う記号")
	pflag.BoolVar(&noUpper, "no-uppercase", false, "大文字を使わない")
	pflag.BoolVarP(&numeric, "numeric", "n", false, "数字だけを使う")
	pflag.BoolVarP(&copyOut, "copy", "c", false, "表示せずクリップボードへコピー")
	pflag.BoolVar(&resetMaster, "reset-master", false, "マスターパスワードを登録し直す（単独で指定）")
	pflag.Parse()

	if resetMaster {
		// 再登録と生成を同時に頼まれても、どちらの意図か曖昧なので単独指定に限定
		if pflag.NFlag() > 1 || pflag.NArg() > 0 {
			return errors.New("--reset-master は他の引数と同時に指定できません")
		}
		path, err := masterPath()
		if err != nil {
			return err
		}
		_, err = registerMaster(path)
		return err
	}

	service, err := resolveService(service, pflag.CommandLine.Changed("service"), pflag.Args())
	if err != nil {
		return err
	}
	if numeric {
		// 文字種の指定が黙って無視されたと誤解させないため、併用はエラー
		for _, name := range []string{"no-uppercase", "no-symbols", "symbols"} {
			if pflag.CommandLine.Changed(name) {
				return fmt.Errorf("-n/--numeric と --%s は同時に指定できません", name)
			}
		}
		symbols = ""
	} else if noSymbols {
		if pflag.CommandLine.Changed("symbols") {
			return errors.New("--no-symbols と --symbols は同時に指定できません")
		}
		symbols = ""
	} else if symbols == "" {
		return errors.New("--symbols に空文字は指定できません。記号を使わない場合は --no-symbols を指定してください")
	}
	f := format{length: length, upper: !noUpper, symbols: symbols, numeric: numeric}
	if err := validate(service, account, revision, f); err != nil {
		return err
	}

	master, err := obtainMaster()
	if err != nil {
		return err
	}
	pw := generate(deriveSeed(master, service, account, revision), f)

	if copyOut {
		if err := clipboard.WriteAll(pw); err != nil {
			return fmt.Errorf("クリップボードへのコピーに失敗しました: %w", err)
		}
		fmt.Fprintln(os.Stderr, "クリップボードにコピーしました")
		return nil
	}
	fmt.Println(pw)
	return nil
}

// resolveService は -s/--service の値と位置引数から、使うサービス名を決定
//
// 両方の指定は、どちらを意図したか曖昧なのでエラー。未指定時の空文字は validate で拒否
func resolveService(flagValue string, flagSet bool, args []string) (string, error) {
	switch {
	case len(args) == 0:
		return flagValue, nil
	case len(args) > 1:
		return "", fmt.Errorf("不明な引数です: %q", args[1])
	case flagSet:
		return "", errors.New("サービス名は -s か位置引数のどちらか一方で指定してください")
	}
	return args[0], nil
}

// validate はコマンドライン引数で受け取った素材と書式設定の検証
func validate(service, account string, revision uint32, f format) error {
	if !serviceRe.MatchString(service) {
		return errors.New("サービス名を英数小文字で指定してください（例: genpw google）")
	}
	if !isPrintableASCII(account) {
		return errors.New("-a/--account には空白を除くASCII文字だけを使ってください")
	}
	if revision < 1 {
		return errors.New("-r/--revision は1以上で指定してください")
	}
	if f.symbols != "" {
		if err := validateSymbols(f.symbols); err != nil {
			return err
		}
	}
	// 各文字種を1文字以上入れるため、長さは文字種の数以上が必要
	minLen := max(minLength, len(f.classes()))
	if f.length < minLen || f.length > maxLength {
		return fmt.Errorf("-l/--length は%d〜%dで指定してください", minLen, maxLength)
	}
	return nil
}

// validateSymbols は --symbols の文字列が英数字以外のASCII記号だけで、重複がないかを検証
//
// 重複を拒否するのは、同じ記号が複数あるとその記号だけ出やすくなり、偏りが生じるため
func validateSymbols(s string) error {
	if !isPrintableASCII(s) || strings.ContainsAny(s, lowerChars+upperChars+digitChars) {
		return errors.New("--symbols には英数字と空白を除くASCII記号だけを指定してください")
	}
	for i := range len(s) {
		if strings.IndexByte(s[i+1:], s[i]) >= 0 {
			return fmt.Errorf("--symbols の記号 %q が重複しています", s[i])
		}
	}
	return nil
}

// isPrintableASCII は s が空白を除くASCII印字可能文字（0x21〜0x7E）だけで構成されるか判定
func isPrintableASCII(s string) bool {
	for i := range len(s) {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// obtainMaster は登録済みの検証値と照合したマスターパスワードを返却
//
// 未登録なら確認入力つきで読み取って登録。登録済みなら1回の入力を検証値と照合
func obtainMaster() ([]byte, error) {
	path, err := masterPath()
	if err != nil {
		return nil, err
	}
	data, err := loadVerifier(path)
	if err != nil {
		return nil, err
	}
	if data == nil {
		return registerMaster(path)
	}
	master, err := readMaster(false)
	if err != nil {
		return nil, err
	}
	ok, err := checkVerifier(data, master)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errors.New("マスターパスワードが登録済みのものと一致しません（変更する場合は --reset-master）")
	}
	return master, nil
}

// registerMaster はマスターパスワードを確認入力つきで読み取り、検証値を path に保存
func registerMaster(path string) ([]byte, error) {
	master, err := readMaster(true)
	if err != nil {
		return nil, err
	}
	data, err := newVerifier(master)
	if err != nil {
		return nil, err
	}
	if err := saveVerifier(path, data); err != nil {
		return nil, err
	}
	return master, nil
}

// readMaster は端末からマスターパスワードを読み取り。confirm が真なら確認のため2回入力
//
// プロンプトは標準エラーに出し、標準出力をパスワード出力専用に保持
func readMaster(confirm bool) ([]byte, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return nil, errors.New("マスターパスワードは端末から入力してください")
	}
	master, err := prompt(fd, "マスターパスワード: ")
	if err != nil {
		return nil, err
	}
	if len(master) == 0 {
		return nil, errors.New("マスターパスワードが空です")
	}
	if !confirm {
		return master, nil
	}
	again, err := prompt(fd, "確認のためもう一度: ")
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(master, again) {
		return nil, errors.New("マスターパスワードが一致しません")
	}
	return master, nil
}

// prompt は入力内容を表示せずに1行を読み取り
func prompt(fd int, label string) ([]byte, error) {
	fmt.Fprint(os.Stderr, label)
	b, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr) // ReadPassword は改行を表示しないため補完
	if err != nil {
		return nil, fmt.Errorf("入力の読み取りに失敗しました: %w", err)
	}
	return b, nil
}
