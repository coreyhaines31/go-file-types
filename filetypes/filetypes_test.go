package filetypes

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
)

// how returns "name/method" for d named file.
func how(d, file string) string {
	m := Identify([]byte(d), file)
	return m.Name + "/" + m.Method.String()
}

// kind returns the type name for d with no file name.
func kind(d string) string {
	return IdentifyBytes([]byte(d)).Name
}

// atOffset returns length zero bytes with sig written at offset at.
func atOffset(sig string, at, length int) []byte {
	b := make([]byte, max(length, at+len(sig)))
	copy(b[at:], sig)
	return b
}

// zipEntry appends one stored (uncompressed) ZIP local file entry.
func zipEntry(b *bytes.Buffer, name, data string) {
	b.WriteString("PK\x03\x04")
	for _, v := range []uint16{20, 0, 0} {
		binary.Write(b, binary.LittleEndian, v)
	}
	for _, v := range []uint32{0, 0, uint32(len(data)), uint32(len(data))} {
		binary.Write(b, binary.LittleEndian, v)
	}
	binary.Write(b, binary.LittleEndian, uint16(len(name)))
	binary.Write(b, binary.LittleEndian, uint16(0))
	b.WriteString(name)
	b.WriteString(data)
}

// zipOf returns a ZIP archive holding stored entries with these names (each holding "x"),
// after a first entry named "mimetype" holding mimetype when it is not "".
func zipOf(names []string, mimetype string) string {
	var b bytes.Buffer
	if mimetype != "" {
		zipEntry(&b, "mimetype", mimetype)
	}
	for _, n := range names {
		zipEntry(&b, n, "x")
	}
	b.WriteString("PK\x01\x02")
	return b.String()
}

func ogg(payload string) string {
	b := atOffset(payload, 28, 64)
	copy(b, "OggS")
	return string(b)
}

func TestKinds(t *testing.T) {
	pe := atOffset("PE\x00\x00", 128, 256)
	copy(pe, "MZ")
	pe[60] = 128
	dos := atOffset("MZ", 0, 256)

	tests := []struct {
		group, in, want string
	}{
		{"images", "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR", "png"},
		{"images", "\xff\xd8\xff\xe0\x00\x10JFIF\x00", "jpeg"},
		{"images", "\xff\xd8\xff\xdb\x00\x43", "jpeg"},
		{"images", "GIF87a\x01\x00\x01\x00", "gif"},
		{"images", "GIF89a\x01\x00\x01\x00", "gif"},
		{"images", "RIFF\x1a\x00\x00\x00WEBPVP8 ", "webp"},
		{"images", "BM\x3a\x00\x00\x00\x00\x00\x00\x00\x36\x00\x00\x00\x28\x00\x00\x00", "bmp"},
		{"images", "II*\x00\x08\x00\x00\x00", "tiff"},
		{"images", "MM\x00*\x00\x00\x00\x08", "tiff"},
		{"images", "\x00\x00\x01\x00\x01\x00\x10\x10", "ico"},
		{"images", "\x00\x00\x02\x00\x01\x00\x10\x10", "cur"},
		{"images", "8BPS\x00\x01", "psd"},
		{"images", "\x00\x00\x00\x1cftypavif\x00\x00\x00\x00avifmif1", "avif"},
		{"images", "\x00\x00\x00\x18ftypheic\x00\x00\x00\x00mif1heic", "heic"},
		{"images", "\x00\x00\x00\x18ftypmif1\x00\x00\x00\x00mif1heic", "heic"},

		{"markup", `<svg xmlns="http://www.w3.org/2000/svg"></svg>`, "svg"},
		{"markup", "\xef\xbb\xbf\n  <?xml version=\"1.0\"?>\n<!-- c -->\n<svg width=\"1\"/>", "svg"},
		{"markup", "<!DOCTYPE svg PUBLIC \"-//W3C//DTD SVG 1.1//EN\">\n<svg/>", "svg"},
		{"markup", `<?xml version="1.0"?><note><to>a</to></note>`, "xml"},
		{"markup", "<!doctype html>\n<html><body>hi</body></html>", "html"},
		{"markup", "<HTML><BODY>hi</BODY></HTML>", "html"},

		{"documents", "%PDF-1.7\n%\xe2\xe3\xcf\xd3\n", "pdf"},
		{"documents", "\n\n%PDF-1.4\n", "pdf"},
		{"documents", `{\rtf1\ansi hello}`, "rtf"},

		{"archives", "PK\x05\x06\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00", "zip"},
		{"archives", zipOf([]string{"hello.txt", "b/c.txt"}, ""), "zip"},
		{"archives", "\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03", "gzip"},
		{"archives", "BZh91AY&SY", "bzip2"},
		{"archives", "\xfd7zXZ\x00\x00\x04", "xz"},
		{"archives", "\x28\xb5\x2f\xfd\x04\x00", "zstd"},
		{"archives", "7z\xbc\xaf\x27\x1c\x00\x04", "7z"},
		{"archives", "Rar!\x1a\x07\x00\xcf\x90", "rar"},
		{"archives", "Rar!\x1a\x07\x01\x00\x33\x92", "rar"},
		{"archives", string(atOffset("ustar\x0000", 257, 512)), "tar"},
		{"archives", string(atOffset("ustar  \x00", 257, 512)), "tar"},
		// tar needs its magic at offset 257 exactly; one byte late is binary.
		{"tar offset", string(atOffset("ustar\x0000", 258, 512)), "binary"},
		// A file too short to reach offset 257 is not tar either.
		{"tar offset", "ustar\x00", "binary"},

		{"zip based", zipOf([]string{"[Content_Types].xml", "_rels/.rels", "word/document.xml"}, ""), "docx"},
		{"zip based", zipOf([]string{"[Content_Types].xml", "_rels/.rels", "xl/workbook.xml"}, ""), "xlsx"},
		{"zip based", zipOf([]string{"[Content_Types].xml", "_rels/.rels", "ppt/presentation.xml"}, ""), "pptx"},
		{"zip based", zipOf([]string{"META-INF/container.xml", "OEBPS/content.opf"}, "application/epub+zip"), "epub"},
		{"zip based", zipOf([]string{"content.xml"}, "application/vnd.oasis.opendocument.text"), "odt"},
		{"zip based", zipOf([]string{"content.xml"}, "application/vnd.oasis.opendocument.spreadsheet"), "ods"},
		{"zip based", zipOf([]string{"content.xml"}, "application/vnd.oasis.opendocument.presentation"), "odp"},
		{"zip based", zipOf([]string{"META-INF/MANIFEST.MF", "com/example/Main.class"}, ""), "jar"},
		{"zip based", zipOf([]string{"AndroidManifest.xml", "META-INF/MANIFEST.MF", "classes.dex"}, ""), "apk"},

		{"audio", "ID3\x04\x00\x00\x00\x00\x00\x00\xff\xfb\x90\x64", "mp3"},
		{"audio", "\xff\xfb\x90\x64\x00\x00\x00\x00", "mp3"},
		{"audio", "\xff\xf3\x48\xc4\x00\x00", "mp3"},
		{"audio", "\xff\xf1\x50\x80\x02\x1f\xfc", "aac"},
		{"audio", "RIFF\x24\x00\x00\x00WAVEfmt ", "wav"},
		{"audio", "fLaC\x00\x00\x00\x22", "flac"},
		// FLAC with an ID3v2 tag in front: a 4-byte tag body, then fLaC.
		{"audio", "ID3\x03\x00\x00\x00\x00\x00\x04abcdfLaC\x00", "flac"},
		{"audio", ogg("\x01vorbis"), "ogg"},
		{"audio", ogg("OpusHead"), "opus"},
		{"audio", "\x00\x00\x00\x20ftypM4A \x00\x00\x00\x00M4A mp42isom", "m4a"},

		{"video", "\x00\x00\x00\x20ftypisom\x00\x00\x02\x00isomiso2avc1mp41", "mp4"},
		{"video", "\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom", "mp4"},
		{"video", "\x00\x00\x00\x14ftypqt  \x00\x00\x02\x00qt  ", "mov"},
		{"video", "\x00\x00\x00\x08moov\x00\x00", "mov"},
		{"video", "\x00\x00\x00\x14ftyp3gp4\x00\x00\x00\x003gp4", "3gp"},
		{"video", "\x1a\x45\xdf\xa3\x9f\x42\x86\x81\x01\x42\xf7\x81\x01\x42\x82\x84webm\x42\x87", "webm"},
		{"video", "\x1a\x45\xdf\xa3\xa3\x42\x86\x81\x01\x42\x82\x88matroska\x42\x87", "mkv"},
		{"video", "RIFF\x00\x00\x00\x00AVI LIST", "avi"},

		{"fonts", "wOFF\x00\x01\x00\x00", "woff"},
		{"fonts", "wOF2\x00\x01\x00\x00", "woff2"},
		{"fonts", "OTTO\x00\x0a\x00\x80", "otf"},
		{"fonts", "\x00\x01\x00\x00\x00\x0f\x00\x80\x00\x03\x00\x70", "ttf"},
		{"programs", "\x00asm\x01\x00\x00\x00", "wasm"},
		{"programs", "\x7fELF\x02\x01\x01\x00", "elf"},
		{"programs", "\xcf\xfa\xed\xfe\x0c\x00\x00\x01", "macho"},
		{"programs", "\xca\xfe\xba\xbe\x00\x00\x00\x02", "macho"},
		{"programs", "\xca\xfe\xba\xbe\x00\x00\x00\x34", "class"},
		{"programs", "SQLite format 3\x00\x10\x00\x01\x01", "sqlite"},
		{"programs", string(pe), "exe"},
		// MZ without a PE header at the stored offset is not an executable.
		{"programs", string(dos), "binary"},

		{"fallback", "caf\xc3\xa9 \xe6\x97\xa5\xe6\x9c\xac\n", "text"},
		// A multibyte character cut off by the sniff window is still text.
		{"fallback", "caf\xc3", "text"},
		// Invalid UTF-8 and NUL bytes are binary.
		{"fallback", "caf\xc3\x28 bad", "binary"},
		{"fallback", "abc\x00def", "binary"},
		// UTF-16 with a byte order mark is text.
		{"fallback", "\xff\xfeh\x00i\x00", "text"},
		// Text that merely starts like a weak signature stays text.
		{"fallback", "BMW makes cars\n", "text"},
		{"fallback", "MZ is a prefix\n", "text"},
	}
	for _, tt := range tests {
		if got := kind(tt.in); got != tt.want {
			t.Errorf("%s: kind(%q) = %q, want %q", tt.group, tt.in, got, tt.want)
		}
	}
}

func TestMIMEOfMatches(t *testing.T) {
	tests := []struct{ in, file, want string }{
		{"<svg/>", "", "image/svg+xml"},
		{zipOf([]string{"word/document.xml"}, ""), "", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"},
		{"\x00\x13\x37\xbe\xef\x00\x01", "", "application/octet-stream"},
		{"hello\n", "", "text/plain"},
		{"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR", "photo.jpg", "image/png"},
	}
	for _, tt := range tests {
		if got := Identify([]byte(tt.in), tt.file).MIME; got != tt.want {
			t.Errorf("Identify(%q, %q).MIME = %q, want %q", tt.in, tt.file, got, tt.want)
		}
	}
}

func TestMP3FrameSyncRejectsReservedFields(t *testing.T) {
	// Layer II (not III) and a reserved sample rate are not MP3 frames.
	for _, in := range []string{"\xff\xfd\x90\x64\x00\x00", "\xff\xfb\x9c\x64\x00\x00"} {
		if got := kind(in); got == "mp3" {
			t.Errorf("kind(%q) = mp3", in)
		}
	}
}

func TestDecisionRules(t *testing.T) {
	png := "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
	ooxml := zipOf([]string{"[Content_Types].xml"}, "")
	blob := "\x00\x13\x37\xbe\xef\x00\x01"
	tests := []struct{ in, file, want string }{
		// A ZIP whose part folders sit past what we read: the extension decides.
		{ooxml, "report.docx", "docx/both"},
		{ooxml, "report.xlsx", "xlsx/both"},
		{ooxml, "report.zip", "zip/both"},
		{ooxml, "report.png", "zip/magic"},
		{ooxml, "", "zip/magic"},
		// Extension fallback when magic is absent.
		{"\x00\x01\x02\x03", "song.mp3", "mp3/extension"},
		{"\x00\x01\x02\x03", "dir/PHOTO.JPG", "jpeg/extension"},
		{"{\"a\": 1}\n", "data.json", "json/both"},
		{"a,b\n1,2\n", "table.csv", "csv/both"},
		{"hello\n", "notes.txt", "text/both"},
		{"# Title\n", "README.md", "markdown/both"},
		// Magic wins over a wrong extension.
		{png, "photo.jpg", "png/magic"},
		{png, "photo.png", "png/both"},
		{png, "PHOTO.PNG", "png/both"},
		{png, "photo", "png/magic"},
		{"%PDF-1.4\n", "invoice.docx", "pdf/magic"},
		// XML refines to SVG or to a text format by name.
		{`<?xml version="1.0"?><a/>`, "a.svg", "svg/both"},
		{`<?xml version="1.0"?><a/>`, "a.json", "json/both"},
		{`<?xml version="1.0"?><a/>`, "a.zip", "xml/magic"},
		// An empty file is empty whatever its name says.
		{"", "", "empty/fallback"},
		{"", "photo.png", "empty/fallback"},
		// Unknown binary and plain text.
		{blob, "", "binary/fallback"},
		{blob, "blob.unknownext", "binary/fallback"},
		{"hello, world\n", "", "text/fallback"},
		{"hello, world\n", "file.weird", "text/fallback"},
	}
	for _, tt := range tests {
		if got := how(tt.in, tt.file); got != tt.want {
			t.Errorf("Identify(%q, %q) = %s, want %s", tt.in, tt.file, got, tt.want)
		}
	}
}

func TestMatchFields(t *testing.T) {
	png := []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
	if got, want := Identify(png, "photo.jpg"), (Match{"png", "image/png", "png", Magic}); got != want {
		t.Errorf("png named photo.jpg = %+v, want %+v", got, want)
	}
	if got, want := Identify([]byte("\x00\x01\x02\x03"), "dir/PHOTO.JPG"), (Match{"jpeg", "image/jpeg", "jpg", Extension}); got != want {
		t.Errorf("bytes named PHOTO.JPG = %+v, want %+v", got, want)
	}
	if got, want := Identify(nil, ""), (Match{"empty", "application/x-empty", "", Fallback}); got != want {
		t.Errorf("empty = %+v, want %+v", got, want)
	}
}

func TestMethodString(t *testing.T) {
	for m, want := range map[Method]string{Magic: "magic", Extension: "extension", Both: "both", Fallback: "fallback"} {
		if m.String() != want {
			t.Errorf("Method(%d).String() = %q, want %q", int(m), m.String(), want)
		}
	}
}

func TestOnlyTheSniffWindowIsRead(t *testing.T) {
	var b strings.Builder
	for b.Len() < SniffLen {
		b.WriteString("plain text line\n")
	}
	b.WriteString("\x00\x00\x00\x00")
	if got := kind(b.String()); got != "text" {
		t.Errorf("text with NULs past the window = %q, want text", got)
	}
}

// Inputs that trip a precondition in the Blood version's byte search must not panic here.
func TestOutOfWindowOffsetsDoNotPanic(t *testing.T) {
	ws := strings.Repeat(" ", 5000) + `<?xml version="1.0"?><a/>`
	if got := kind(ws); got != "xml" {
		t.Errorf("xml after 5000 spaces = %q, want xml", got)
	}
	// A data-descriptor entry whose extra field runs past the end of the input.
	dd := "PK\x03\x04\x14\x00\x08\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x04\x00\x60\xeaabcd"
	if got := kind(dd); got != "zip" {
		t.Errorf("truncated data-descriptor zip = %q, want zip", got)
	}
}

func TestExtensionOf(t *testing.T) {
	tests := []struct{ in, want string }{
		{"photo.JPG", "jpg"},
		{"a/b/archive.tar.gz", "gz"},
		{`C:\docs\report.Docx`, "docx"},
		{".bashrc", ""},
		{"dir.d/Makefile", ""},
		{"trailing.", ""},
		{"", ""},
		{"-", ""},
		{"dir/.hidden", ""},
		{"a.b/c.TxT", "txt"},
	}
	for _, tt := range tests {
		if got := ExtensionOf(tt.in); got != tt.want {
			t.Errorf("ExtensionOf(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestTableLookups(t *testing.T) {
	if got, ok := ByName("png"); !ok || got.MIME != "image/png" {
		t.Errorf("ByName(png) = %+v, %v", got, ok)
	}
	if _, ok := ByName("nope"); ok {
		t.Error("ByName(nope) found a type")
	}
	if got, ok := ByExtension("JPEG"); !ok || got.Name != "jpeg" {
		t.Errorf("ByExtension(JPEG) = %+v, %v", got, ok)
	}
	if got, ok := ByExtension("tgz"); !ok || got.Name != "gzip" {
		t.Errorf("ByExtension(tgz) = %+v, %v", got, ok)
	}
	for _, e := range []string{"", "zzz"} {
		if _, ok := ByExtension(e); ok {
			t.Errorf("ByExtension(%q) found a type", e)
		}
	}
}

func TestEveryExtensionMapsBackToItsOwnType(t *testing.T) {
	names := map[string]bool{}
	for _, ft := range All() {
		if names[ft.Name] {
			t.Errorf("duplicate type name %q", ft.Name)
		}
		names[ft.Name] = true
		if ft.Ext != "" && !slices.Contains(ft.Exts, ft.Ext) {
			t.Errorf("%s: canonical ext %q not in exts", ft.Name, ft.Ext)
		}
		for _, e := range ft.Exts {
			if back, _ := ByExtension(e); back.Name != ft.Name {
				t.Errorf("ByExtension(%q) = %q, want %q", e, back.Name, ft.Name)
			}
		}
		if ft.Parent != "" && ft.Parent != "text" {
			if _, ok := ByName(ft.Parent); !ok {
				t.Errorf("%s: unknown parent %q", ft.Name, ft.Parent)
			}
		}
	}
}

func TestAllReturnsACopy(t *testing.T) {
	a := All()
	a[0].Exts[0] = "changed"
	a[0].Name = "changed"
	if b := All(); b[0].Name != "png" || b[0].Exts[0] != "png" {
		t.Errorf("All() shares state with callers: %+v", b[0])
	}
}

// testdata/list.json is `filetype list --json` from the Blood version at commit 4249b97; the
// Go table must hold the same records in the same order.
func TestTableMatchesBloodTable(t *testing.T) {
	want, err := os.ReadFile("testdata/list.json")
	if err != nil {
		t.Fatal(err)
	}
	got, err := json.Marshal(All())
	if err != nil {
		t.Fatal(err)
	}
	if string(got)+"\n" != string(want) {
		t.Errorf("table differs from testdata/list.json:\n got %s\nwant %s", got, want)
	}
}
