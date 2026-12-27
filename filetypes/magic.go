// Magic-signature detection. Each check below is written from the format's public
// specification (see NOTICE); none is copied from libmagic or shared-mime-info.

package filetypes

import (
	"bytes"
	"encoding/binary"
	"unicode/utf8"
)

// SniffLen is how many leading bytes Identify looks at, at most. Most signatures sit in the
// first 16 bytes; tar needs offset 257, and telling ZIP-based formats apart walks the first
// local file headers, which usually fit well inside this window.
const SniffLen = 65536

// Offsets are uint64 so that sizes read from the input (up to 32 bits) never overflow.

// has reports whether d holds sig at offset at.
func has(d []byte, at uint64, sig string) bool {
	n := uint64(len(d))
	return at <= n && uint64(len(sig)) <= n-at && string(d[at:at+uint64(len(sig))]) == sig
}

func u16LE(d []byte, at uint64) uint64 { return uint64(binary.LittleEndian.Uint16(d[at:])) }
func u32LE(d []byte, at uint64) uint64 { return uint64(binary.LittleEndian.Uint32(d[at:])) }
func u32BE(d []byte, at uint64) uint64 { return uint64(binary.BigEndian.Uint32(d[at:])) }

// find returns the offset of the first needle in d[from:to], or to when there is none
// (including when from is past to).
func find(d []byte, from, to uint64, needle string) uint64 {
	if from > to {
		return to
	}
	if i := bytes.Index(d[from:to], []byte(needle)); i >= 0 {
		return from + uint64(i)
	}
	return to
}

// Sniff returns the name of the type whose magic signature head starts with, or "" when no
// signature matches. head is the start of a file; it may be shorter than the file.
func Sniff(head []byte) string {
	d := head
	n := uint64(len(d))
	if n == 0 {
		return ""
	}
	// Images
	switch {
	case has(d, 0, "\x89PNG\r\n\x1a\n"):
		return "png"
	case has(d, 0, "\xff\xd8\xff"):
		return "jpeg"
	case has(d, 0, "GIF87a") || has(d, 0, "GIF89a"):
		return "gif"
	case has(d, 0, "II*\x00") || has(d, 0, "MM\x00*"):
		return "tiff"
	case has(d, 0, "8BPS"):
		return "psd"
	case isBMP(d):
		return "bmp"
	case has(d, 0, "\x00\x00\x01\x00") && n >= 6 && u16LE(d, 4) > 0:
		return "ico"
	case has(d, 0, "\x00\x00\x02\x00") && n >= 6 && u16LE(d, 4) > 0:
		return "cur"
	}
	// RIFF containers: WebP, WAVE, AVI
	if has(d, 0, "RIFF") {
		switch {
		case has(d, 8, "WEBP"):
			return "webp"
		case has(d, 8, "WAVE"):
			return "wav"
		case has(d, 8, "AVI "):
			return "avi"
		}
	}
	switch {
	// Documents
	case isPDF(d):
		return "pdf"
	case has(d, 0, `{\rtf`):
		return "rtf"
	// Archives and compression
	case has(d, 0, "PK\x03\x04"):
		return zipKind(d)
	case has(d, 0, "PK\x05\x06") || has(d, 0, "PK\x07\x08"):
		return "zip"
	case has(d, 0, "\x1f\x8b\x08"):
		return "gzip"
	case has(d, 0, "BZh") && n >= 4 && d[3] >= '1' && d[3] <= '9':
		return "bzip2"
	case has(d, 0, "\xfd7zXZ\x00"):
		return "xz"
	case has(d, 0, "\x28\xb5\x2f\xfd"):
		return "zstd"
	case has(d, 0, "7z\xbc\xaf\x27\x1c"):
		return "7z"
	case has(d, 0, "Rar!\x1a\x07\x00") || has(d, 0, "Rar!\x1a\x07\x01\x00"):
		return "rar"
	case has(d, 257, "ustar\x00") || has(d, 257, "ustar  \x00"):
		return "tar"
	// Audio
	case has(d, 0, "fLaC"):
		return "flac"
	case has(d, 0, "OggS"):
		return oggKind(d)
	case has(d, 0, "ID3"):
		return id3Kind(d)
	case isMP3Frame(d, 0):
		return "mp3"
	case n >= 2 && d[0] == 0xff && d[1]&0xf6 == 0xf0:
		return "aac"
	// ISO base media (MP4 family) and QuickTime
	case has(d, 4, "ftyp"):
		return ftypKind(d)
	case has(d, 4, "moov") || has(d, 4, "mdat") || has(d, 4, "wide"):
		return "mov"
	// Matroska and WebM
	case has(d, 0, "\x1a\x45\xdf\xa3"):
		return ebmlKind(d)
	// Fonts
	case has(d, 0, "wOFF"):
		return "woff"
	case has(d, 0, "wOF2"):
		return "woff2"
	case has(d, 0, "OTTO"):
		return "otf"
	case has(d, 0, "\x00\x01\x00\x00") && n >= 12:
		return "ttf"
	// Executables and databases
	case has(d, 0, "\x00asm"):
		return "wasm"
	case has(d, 0, "\x7fELF"):
		return "elf"
	case has(d, 0, "\xfe\xed\xfa\xce") || has(d, 0, "\xfe\xed\xfa\xcf") || has(d, 0, "\xce\xfa\xed\xfe") || has(d, 0, "\xcf\xfa\xed\xfe"):
		return "macho"
	case has(d, 0, "\xca\xfe\xba\xbe") && n >= 8:
		// Java class files and Mach-O universal binaries share this magic. A class file's
		// next word is its version (major >= 45); a universal binary's is its small arch count.
		if u32BE(d, 4) < 45 {
			return "macho"
		}
		return "class"
	case isPE(d):
		return "exe"
	case has(d, 0, "SQLite format 3\x00"):
		return "sqlite"
	}
	// Markup with a recognizable start
	return markupKind(d)
}

// isBMP: "BM", then a DIB header whose size is one the format defines.
func isBMP(d []byte) bool {
	if !has(d, 0, "BM") || len(d) < 18 {
		return false
	}
	switch u32LE(d, 14) {
	case 12, 40, 52, 56, 64, 108, 124:
		return true
	}
	return false
}

// isPDF: "%PDF-" at the start, or within the first 1024 bytes as readers allow.
func isPDF(d []byte) bool {
	limit := min(uint64(len(d)), 1024)
	return find(d, 0, limit, "%PDF-")+5 <= limit
}

// isPE: "MZ", then "PE\0\0" at the offset stored at 0x3C, when that offset is in the window.
func isPE(d []byte) bool {
	if !has(d, 0, "MZ") || len(d) < 64 {
		return false
	}
	return has(d, u32LE(d, 60), "PE\x00\x00")
}

// isMP3Frame reports an MPEG audio layer III frame header at at: 11 sync bits, a defined
// version, layer III, and a bitrate and sample rate index that are not reserved.
func isMP3Frame(d []byte, at uint64) bool {
	if at+3 > uint64(len(d)) || d[at] != 0xff || d[at+1]&0xe0 != 0xe0 {
		return false
	}
	version := (d[at+1] >> 3) & 3
	layer := (d[at+1] >> 1) & 3
	bitrate := d[at+2] >> 4
	rate := (d[at+2] >> 2) & 3
	return version != 1 && layer == 1 && bitrate != 15 && rate != 3
}

// id3Kind: an ID3v2 tag is usually MP3, but FLAC files may also carry one. The tag size is
// four 7-bit bytes at offset 6, plus a 10-byte header (and a 10-byte footer when flagged).
func id3Kind(d []byte) string {
	if len(d) < 10 {
		return "mp3"
	}
	size := uint64(d[6])<<21 | uint64(d[7])<<14 | uint64(d[8])<<7 | uint64(d[9])
	var footer uint64
	if d[5]&0x10 != 0 {
		footer = 10
	}
	if has(d, 10+size+footer, "fLaC") {
		return "flac"
	}
	return "mp3"
}

// oggKind: the codec's identification header starts the first page's payload (offset 28
// for a first page with one segment).
func oggKind(d []byte) string {
	switch {
	case has(d, 28, "OpusHead"):
		return "opus"
	case has(d, 28, "\x80theora"):
		return "ogv"
	}
	return "ogg"
}

// ftypKind: in an ISO base media file, the major brand at offset 8, then the compatible
// brands, name the profile.
func ftypKind(d []byte) string {
	if len(d) < 12 {
		return "mp4"
	}
	boxLen := min(u32BE(d, 0), uint64(len(d)))
	if kind := brandKind(d, 8); kind != "" {
		return kind
	}
	// Compatible brands run from offset 16 to the end of the ftyp box.
	for at := uint64(16); at+4 <= boxLen; at += 4 {
		if k := brandKind(d, at); k == "avif" || k == "heic" {
			return k
		}
	}
	return "mp4"
}

func brandKind(d []byte, at uint64) string {
	is := func(brands ...string) bool {
		for _, b := range brands {
			if has(d, at, b) {
				return true
			}
		}
		return false
	}
	switch {
	case is("qt  "):
		return "mov"
	case is("M4A ", "M4B ", "M4P "):
		return "m4a"
	case is("avif", "avis"):
		return "avif"
	case is("heic", "heix", "heim", "heis", "hevc", "hevx"):
		return "heic"
	case is("3gp", "3g2"):
		return "3gp"
	}
	return ""
}

// ebmlKind: the DocType element (ID 0x4282) in the EBML header says "webm" or "matroska".
func ebmlKind(d []byte) string {
	limit := min(uint64(len(d)), 4096)
	at := find(d, 4, limit, "\x42\x82")
	if at+3 > limit {
		return "mkv"
	}
	// A one-byte EBML size has its top bit set; the doctype follows it.
	if d[at+2]&0x80 == 0 {
		return "mkv"
	}
	if has(d, at+3, "webm") {
		return "webm"
	}
	return "mkv"
}

// zipKind names the ZIP-based format whose first local file headers say what it is. It
// walks local headers inside d only and stops at the first one it cannot follow.
func zipKind(d []byte) string {
	n := uint64(len(d))
	seenContentTypes := false
	seenMetaManifest := false
	for at, count := uint64(0), 0; count < 64 && at+30 <= n && has(d, at, "PK\x03\x04"); count++ {
		flags := u16LE(d, at+6)
		method := u16LE(d, at+8)
		csize := u32LE(d, at+18)
		nameLen := u16LE(d, at+26)
		extraLen := u16LE(d, at+28)
		nameAt := at + 30
		if nameAt+nameLen > n {
			break
		}
		name := string(d[nameAt : nameAt+nameLen])
		dataAt := nameAt + nameLen + extraLen
		// OpenDocument and EPUB put an uncompressed "mimetype" entry first.
		if count == 0 && name == "mimetype" && method == 0 {
			if k := mimetypeKind(d, dataAt, csize); k != "" {
				return k
			}
		}
		switch {
		case name == "AndroidManifest.xml" || name == "classes.dex":
			return "apk"
		case len(name) >= 5 && name[:5] == "word/":
			return "docx"
		case len(name) >= 3 && name[:3] == "xl/":
			return "xlsx"
		case len(name) >= 4 && name[:4] == "ppt/":
			return "pptx"
		}
		if name == "[Content_Types].xml" {
			seenContentTypes = true
		}
		if name == "META-INF/MANIFEST.MF" || (len(name) >= 6 && name[len(name)-6:] == ".class") {
			seenMetaManifest = true
		}
		// With a data descriptor (flag bit 3) the sizes here are zero: search for the next
		// local header instead of skipping by size.
		if flags&8 != 0 {
			at = find(d, dataAt, n, "PK\x03\x04")
		} else {
			at = dataAt + csize
		}
	}
	if seenMetaManifest && !seenContentTypes {
		return "jar"
	}
	return "zip"
}

func mimetypeKind(d []byte, at, length uint64) string {
	if at+length > uint64(len(d)) || length > 128 {
		return ""
	}
	switch string(d[at : at+length]) {
	case "application/epub+zip":
		return "epub"
	case "application/vnd.oasis.opendocument.text":
		return "odt"
	case "application/vnd.oasis.opendocument.spreadsheet":
		return "ods"
	case "application/vnd.oasis.opendocument.presentation":
		return "odp"
	}
	return ""
}

// markupKind recognizes SVG, HTML and XML: text that starts (after a UTF-8 byte order mark
// and whitespace) with a recognizable tag.
func markupKind(d []byte) string {
	n := uint64(len(d))
	start := uint64(0)
	if has(d, 0, "\xef\xbb\xbf") {
		start = 3
	}
	for start < n && (d[start] == ' ' || d[start] == '\t' || d[start] == '\n' || d[start] == '\r') {
		start++
	}
	if start >= n || d[start] != '<' {
		return ""
	}
	limit := min(n, 4096)
	hasSVG := find(d, start, limit, "<svg") < limit
	switch {
	case startsFold(d, start, "<svg"):
		return "svg"
	case startsFold(d, start, "<!doctype html") || startsFold(d, start, "<html"):
		return "html"
	case startsFold(d, start, "<?xml") || startsFold(d, start, "<!--") || startsFold(d, start, "<!doctype svg"):
		if hasSVG {
			return "svg"
		}
		if startsFold(d, start, "<?xml") {
			return "xml"
		}
	}
	return ""
}

// startsFold reports whether d holds lit at offset at, ignoring ASCII case only.
func startsFold(d []byte, at uint64, lit string) bool {
	n := uint64(len(d))
	if at > n || uint64(len(lit)) > n-at {
		return false
	}
	for i := range len(lit) {
		if lowerByte(d[at+uint64(i)]) != lowerByte(lit[i]) {
			return false
		}
	}
	return true
}

func lowerByte(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + ('a' - 'A')
	}
	return c
}

// LooksLikeText reports whether head looks like text: UTF-16 with a byte order mark, or
// UTF-8 with no NUL bytes and almost no control characters. A multibyte character cut off
// at the end of head is allowed, since head may be only the start of a file.
func LooksLikeText(head []byte) bool {
	d := head
	if len(d) == 0 {
		return false
	}
	if has(d, 0, "\xff\xfe") || has(d, 0, "\xfe\xff") {
		return true
	}
	end := rewindIncomplete(d)
	if !utf8.Valid(d[:end]) {
		return false
	}
	controls := 0
	for _, b := range d[:end] {
		if b == 0 {
			return false
		}
		if (b < 32 && b != '\t' && b != '\n' && b != '\r' && b != '\f' && b != 0x1b) || b == 0x7f {
			controls++
		}
	}
	// Allow a stray control character or two in real text, but no more than 1 in 100.
	return controls*100 <= end
}

// rewindIncomplete returns len(d) minus any trailing UTF-8 lead byte whose sequence is cut
// off: a 2-, 3- or 4-byte lead in the last one, two or three bytes respectively. It checks
// lead-byte thresholds only.
func rewindIncomplete(d []byte) int {
	n := len(d)
	switch {
	case n >= 1 && d[n-1] >= 0xc0:
		return n - 1
	case n >= 2 && d[n-2] >= 0xe0:
		return n - 2
	case n >= 3 && d[n-3] >= 0xf0:
		return n - 3
	}
	return n
}
