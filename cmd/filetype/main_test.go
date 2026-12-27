package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coreyhaines31/go-file-types/filetypes"
)

type result struct {
	code           int
	stdout, stderr string
}

// cli runs filetype with args and stdin in the current directory.
func cli(stdin string, args ...string) result {
	var out, errOut strings.Builder
	code := run(args, strings.NewReader(stdin), &out, &errOut)
	return result{code, out.String(), errOut.String()}
}

// inDir moves the test into a temporary directory holding these files.
func inDir(t *testing.T, files map[string]string) {
	t.Helper()
	dir := t.TempDir()
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(dir)
}

func TestIdentifiesAFileAndPrintsText(t *testing.T) {
	inDir(t, map[string]string{"photo.jpg": "\xff\xd8\xff\xe0\x00\x10JFIF\x00"})
	got := cli("", "photo.jpg")
	if want := (result{0, "photo.jpg: image/jpeg (jpeg, .jpg, both)\n", ""}); got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestMagicWinsAndJSONListsEveryInput(t *testing.T) {
	inDir(t, map[string]string{"archive.bin": "\x1f\x8b\x08\x00\x00\x00\x00\x00", "notes": "hello\n"})
	got := cli("", "--json", "archive.bin", "notes")
	want := `[{"path":"archive.bin","name":"gzip","mime":"application/gzip","ext":"gz","method":"magic","bytes_read":8},` +
		`{"path":"notes","name":"text","mime":"text/plain","ext":"txt","method":"fallback","bytes_read":6}]` + "\n"
	if got.code != 0 || got.stdout != want {
		t.Errorf("got %+v, want stdout %s", got, want)
	}
}

func TestReadsStdinWithANameHint(t *testing.T) {
	inDir(t, nil)
	for _, args := range [][]string{{"--name", "table.csv", "-"}, {"--name=table.csv", "-"}} {
		got := cli("a,b\n1,2\n", args...)
		if want := (result{0, "-: text/csv (csv, .csv, both)\n", ""}); got != want {
			t.Errorf("%v: got %+v, want %+v", args, got, want)
		}
	}
}

func TestEmptyStdinIsEmpty(t *testing.T) {
	inDir(t, nil)
	got := cli("", "-")
	if want := (result{0, "-: application/x-empty (empty, fallback)\n", ""}); got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestStdinReadsOnlyTheSniffWindow(t *testing.T) {
	inDir(t, nil)
	got := cli(strings.Repeat("x", filetypes.SniffLen+10), "--json", "-")
	if !strings.Contains(got.stdout, `"bytes_read":65536}`) {
		t.Errorf("got %+v", got)
	}
}

func TestMissingFileExits1AndStillReportsTheOthers(t *testing.T) {
	inDir(t, map[string]string{"a.png": "\x89PNG\r\n\x1a\n"})
	got := cli("", "missing.bin", "a.png")
	want := result{1, "a.png: image/png (png, .png, both)\n", "filetype: missing.bin: no such file\n"}
	if got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestMissingFileInJSONIsAnErrorObject(t *testing.T) {
	inDir(t, nil)
	got := cli("", "--json", "nope")
	if got.code != 1 || got.stdout != `[{"path":"nope","error":"no such file"}]`+"\n" {
		t.Errorf("got %+v", got)
	}
}

func TestReadErrorsNameTheReason(t *testing.T) {
	inDir(t, map[string]string{"notes": "hi\n"})
	if err := os.Mkdir("dir", 0o755); err != nil {
		t.Fatal(err)
	}
	tests := []struct{ path, want string }{
		{"dir", "filetype: dir: is a directory\n"},
		{".", "filetype: .: is a directory\n"},
		{"notes/x", "filetype: notes/x: a path component is not a directory\n"},
	}
	for _, tt := range tests {
		if got := cli("", tt.path); got.code != 1 || got.stderr != tt.want || got.stdout != "" {
			t.Errorf("%s: got %+v, want stderr %q", tt.path, got, tt.want)
		}
	}
}

func TestBadUsageExits2(t *testing.T) {
	inDir(t, nil)
	tests := []struct {
		args []string
		msg  string
	}{
		{nil, "no input files (use - for stdin)"},
		{[]string{"--bogus", "x"}, "unknown option: --bogus"},
		{[]string{"-x"}, "unknown option: -x"},
		{[]string{"--help", "--bogus"}, "unknown option: --bogus"},
		{[]string{"--name"}, "--name needs a value"},
		{[]string{"list", "extra"}, "list takes no files"},
		{[]string{"list", "list"}, "list takes no files"},
		{[]string{"--json"}, "no input files (use - for stdin)"},
	}
	for _, tt := range tests {
		got := cli("", tt.args...)
		want := result{2, "", "filetype: " + tt.msg + "\nTry 'filetype --help'.\n"}
		if got != want {
			t.Errorf("%v: got %+v, want %+v", tt.args, got, want)
		}
	}
}

func TestHelpAndVersionExit0(t *testing.T) {
	inDir(t, nil)
	for _, args := range [][]string{{"--help"}, {"-h"}, {"--version", "--help"}, {"list", "-h"}} {
		got := cli("", args...)
		if got.code != 0 || got.stdout != usage || got.stderr != "" {
			t.Errorf("%v: got %+v", args, got)
		}
	}
	if !strings.HasPrefix(usage, "filetype: identify files") || !strings.Contains(usage, "filetype list [--json]") {
		t.Errorf("usage text changed: %q", usage)
	}
	for _, args := range [][]string{{"-V"}, {"--version"}} {
		if got := cli("", args...); got != (result{0, "filetype 0.1.0\n", ""}) {
			t.Errorf("%v: got %+v", args, got)
		}
	}
}

// testdata/list.txt is `filetype list` from the Blood version at commit 4249b97.
func TestListPrintsEveryType(t *testing.T) {
	want, err := os.ReadFile("testdata/list.txt")
	if err != nil {
		t.Fatal(err)
	}
	inDir(t, nil)
	for _, args := range [][]string{{"list"}, {"--name", "x", "list"}} {
		got := cli("", args...)
		if got.code != 0 || got.stdout != string(want) {
			t.Errorf("%v: got %+v, want stdout %s", args, got, want)
		}
	}
	if n := strings.Count(string(want), "\n"); n != len(filetypes.All()) {
		t.Errorf("list has %d lines, table has %d types", n, len(filetypes.All()))
	}
}

func TestListJSONDecodesBackToTheTable(t *testing.T) {
	inDir(t, nil)
	for _, args := range [][]string{{"list", "--json"}, {"--json", "list"}} {
		got := cli("", args...)
		var back []filetypes.FileType
		if err := json.Unmarshal([]byte(got.stdout), &back); err != nil || got.code != 0 {
			t.Fatalf("%v: %v, %+v", args, err, got)
		}
		if len(back) != len(filetypes.All()) || back[0].Name != "png" || back[0].Exts[0] != "png" {
			t.Errorf("%v: decoded %d types, first %+v", args, len(back), back[0])
		}
	}
}

func TestAFileNamedListIsAFileAfterAnOperandOrDashDash(t *testing.T) {
	inDir(t, map[string]string{"list": "hi\n", "a": "\x00\x01"})
	tests := []struct {
		args []string
		want string
	}{
		{[]string{"--", "list"}, "list: text/plain (text, .txt, fallback)\n"},
		{[]string{"./list"}, "./list: text/plain (text, .txt, fallback)\n"},
		{[]string{"a", "list"}, "a: application/octet-stream (binary, .bin, fallback)\nlist: text/plain (text, .txt, fallback)\n"},
	}
	for _, tt := range tests {
		if got := cli("", tt.args...); got != (result{0, tt.want, ""}) {
			t.Errorf("%v: got %+v, want stdout %q", tt.args, got, tt.want)
		}
	}
	// After "--", an option-looking argument is a file name too.
	if got := cli("", "--", "--json"); got.code != 1 || got.stderr != "filetype: --json: no such file\n" {
		t.Errorf("-- --json: got %+v", got)
	}
}

func TestJSONStringsEscapeLikeBlood(t *testing.T) {
	inDir(t, nil)
	got := cli("", "--json", "a<b>&\"q\\\u2028\t\x01\x7f\xff")
	want := `[{"path":"a<b>&\"q\\` + "\u2028" + `\t\u0001` + "\x7f�" + `","error":"no such file"}]` + "\n"
	if got.stdout != want {
		t.Errorf("got  %q\nwant %q", got.stdout, want)
	}
}

func TestTypesWithoutAnExtensionOmitIt(t *testing.T) {
	inDir(t, map[string]string{"prog": "\x7fELF\x02\x01\x01\x00", "empty": ""})
	got := cli("", "prog", "empty")
	want := "prog: application/x-elf (elf, magic)\nempty: application/x-empty (empty, fallback)\n"
	if got != (result{0, want, ""}) {
		t.Errorf("got %+v, want stdout %q", got, want)
	}
}
