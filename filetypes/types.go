// The table of file types this package knows. Every signature is encoded by hand from the
// format's public specification; see NOTICE for the list of sources.

package filetypes

import (
	"slices"
	"strings"
	"unicode/utf8"
)

// FileType is one file type: a short name, its MIME type, its canonical extension and the
// other extensions it goes by.
type FileType struct {
	// Name is the short stable name, such as "png" or "docx".
	Name string `json:"name"`
	// MIME is the MIME type, such as "image/png".
	MIME string `json:"mime"`
	// Ext is the canonical extension without the dot, or "" when the type has none.
	Ext string `json:"ext"`
	// Exts lists every extension that maps to this type, canonical one first.
	Exts []string `json:"exts"`
	// Parent is the container this type refines, such as "zip" for "docx" or "text" for
	// "json"; "" when none. A file whose magic says Parent and whose extension says this
	// type is reported as this type.
	Parent string `json:"parent"`
	// Magic reports whether this type has a magic signature, so it can be found from bytes
	// alone.
	Magic bool `json:"magic"`
	// Description is a human description.
	Description string `json:"description"`
}

func (t FileType) clone() FileType {
	t.Exts = slices.Clone(t.Exts)
	return t
}

func ft(name, mime, ext string, exts []string, parent string, magic bool, description string) FileType {
	return FileType{Name: name, MIME: mime, Ext: ext, Exts: exts, Parent: parent, Magic: magic, Description: description}
}

// table holds every type, in the order `filetype list` prints them. Callers get copies.
var table = []FileType{
	// Images
	ft("png", "image/png", "png", []string{"png"}, "", true, "Portable Network Graphics"),
	ft("jpeg", "image/jpeg", "jpg", []string{"jpg", "jpeg", "jpe", "jfif"}, "", true, "JPEG image"),
	ft("gif", "image/gif", "gif", []string{"gif"}, "", true, "Graphics Interchange Format"),
	ft("webp", "image/webp", "webp", []string{"webp"}, "", true, "WebP image"),
	ft("bmp", "image/bmp", "bmp", []string{"bmp", "dib"}, "", true, "Windows bitmap"),
	ft("tiff", "image/tiff", "tif", []string{"tif", "tiff"}, "", true, "Tagged Image File Format"),
	ft("ico", "image/vnd.microsoft.icon", "ico", []string{"ico"}, "", true, "Windows icon"),
	ft("cur", "image/x-win-bitmap", "cur", []string{"cur"}, "", true, "Windows cursor"),
	ft("avif", "image/avif", "avif", []string{"avif"}, "", true, "AV1 Image File Format"),
	ft("heic", "image/heic", "heic", []string{"heic", "heif"}, "", true, "High Efficiency Image File Format"),
	ft("psd", "image/vnd.adobe.photoshop", "psd", []string{"psd"}, "", true, "Adobe Photoshop document"),
	ft("svg", "image/svg+xml", "svg", []string{"svg"}, "xml", true, "Scalable Vector Graphics (text)"),
	// Documents
	ft("pdf", "application/pdf", "pdf", []string{"pdf"}, "", true, "Portable Document Format"),
	ft("rtf", "application/rtf", "rtf", []string{"rtf"}, "text", true, "Rich Text Format"),
	ft("docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document", "docx", []string{"docx", "docm", "dotx"}, "zip", true, "Word document (Office Open XML)"),
	ft("xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "xlsx", []string{"xlsx", "xlsm", "xltx"}, "zip", true, "Excel workbook (Office Open XML)"),
	ft("pptx", "application/vnd.openxmlformats-officedocument.presentationml.presentation", "pptx", []string{"pptx", "pptm", "potx"}, "zip", true, "PowerPoint presentation (Office Open XML)"),
	ft("odt", "application/vnd.oasis.opendocument.text", "odt", []string{"odt"}, "zip", true, "OpenDocument text"),
	ft("ods", "application/vnd.oasis.opendocument.spreadsheet", "ods", []string{"ods"}, "zip", true, "OpenDocument spreadsheet"),
	ft("odp", "application/vnd.oasis.opendocument.presentation", "odp", []string{"odp"}, "zip", true, "OpenDocument presentation"),
	ft("epub", "application/epub+zip", "epub", []string{"epub"}, "zip", true, "EPUB e-book"),
	// Archives and compression
	ft("zip", "application/zip", "zip", []string{"zip"}, "", true, "ZIP archive"),
	ft("jar", "application/java-archive", "jar", []string{"jar", "war", "ear"}, "zip", true, "Java archive"),
	ft("apk", "application/vnd.android.package-archive", "apk", []string{"apk"}, "zip", true, "Android package"),
	ft("gzip", "application/gzip", "gz", []string{"gz", "tgz"}, "", true, "gzip compressed data"),
	ft("bzip2", "application/x-bzip2", "bz2", []string{"bz2", "tbz2"}, "", true, "bzip2 compressed data"),
	ft("xz", "application/x-xz", "xz", []string{"xz", "txz"}, "", true, "XZ compressed data"),
	ft("zstd", "application/zstd", "zst", []string{"zst"}, "", true, "Zstandard compressed data"),
	ft("tar", "application/x-tar", "tar", []string{"tar"}, "", true, "tar archive (POSIX ustar or GNU)"),
	ft("7z", "application/x-7z-compressed", "7z", []string{"7z"}, "", true, "7-Zip archive"),
	ft("rar", "application/vnd.rar", "rar", []string{"rar"}, "", true, "RAR archive (v4 or v5)"),
	// Audio
	ft("mp3", "audio/mpeg", "mp3", []string{"mp3"}, "", true, "MPEG audio layer III (ID3 tag or frame sync)"),
	ft("aac", "audio/aac", "aac", []string{"aac"}, "", true, "AAC audio in ADTS frames"),
	ft("wav", "audio/wav", "wav", []string{"wav"}, "", true, "WAVE audio"),
	ft("flac", "audio/flac", "flac", []string{"flac"}, "", true, "Free Lossless Audio Codec"),
	ft("ogg", "audio/ogg", "ogg", []string{"ogg", "oga"}, "", true, "Ogg container (Vorbis or other audio)"),
	ft("opus", "audio/opus", "opus", []string{"opus"}, "ogg", true, "Opus audio in Ogg"),
	ft("m4a", "audio/mp4", "m4a", []string{"m4a", "m4b"}, "mp4", true, "MPEG-4 audio"),
	// Video
	ft("mp4", "video/mp4", "mp4", []string{"mp4", "m4v"}, "", true, "MPEG-4 (ISO base media file)"),
	ft("mov", "video/quicktime", "mov", []string{"mov", "qt"}, "mp4", true, "QuickTime movie"),
	ft("3gp", "video/3gpp", "3gp", []string{"3gp", "3g2"}, "mp4", true, "3GPP multimedia"),
	ft("webm", "video/webm", "webm", []string{"webm"}, "mkv", true, "WebM (Matroska profile)"),
	ft("mkv", "video/x-matroska", "mkv", []string{"mkv", "mka", "mk3d"}, "", true, "Matroska"),
	ft("avi", "video/x-msvideo", "avi", []string{"avi"}, "", true, "Audio Video Interleave"),
	ft("ogv", "video/ogg", "ogv", []string{"ogv"}, "ogg", true, "Theora video in Ogg"),
	// Fonts
	ft("woff", "font/woff", "woff", []string{"woff"}, "", true, "Web Open Font Format"),
	ft("woff2", "font/woff2", "woff2", []string{"woff2"}, "", true, "Web Open Font Format 2"),
	ft("ttf", "font/ttf", "ttf", []string{"ttf"}, "", true, "TrueType font"),
	ft("otf", "font/otf", "otf", []string{"otf"}, "", true, "OpenType font (CFF outlines)"),
	// Executables and databases
	ft("wasm", "application/wasm", "wasm", []string{"wasm"}, "", true, "WebAssembly binary module"),
	ft("elf", "application/x-elf", "", []string{"elf", "so", "o"}, "", true, "ELF executable or object"),
	ft("macho", "application/x-mach-binary", "", []string{"dylib"}, "", true, "Mach-O executable or object"),
	ft("exe", "application/vnd.microsoft.portable-executable", "exe", []string{"exe", "dll"}, "", true, "Windows PE executable"),
	ft("class", "application/java-vm", "class", []string{"class"}, "", true, "Java class file"),
	ft("sqlite", "application/vnd.sqlite3", "sqlite", []string{"sqlite", "sqlite3", "db"}, "", true, "SQLite 3 database"),
	// Text formats
	ft("html", "text/html", "html", []string{"html", "htm"}, "text", true, "HTML document"),
	ft("xml", "application/xml", "xml", []string{"xml"}, "text", true, "XML document"),
	ft("json", "application/json", "json", []string{"json"}, "text", false, "JSON (by extension)"),
	ft("csv", "text/csv", "csv", []string{"csv"}, "text", false, "Comma-separated values (by extension)"),
	ft("markdown", "text/markdown", "md", []string{"md", "markdown"}, "text", false, "Markdown (by extension)"),
	ft("css", "text/css", "css", []string{"css"}, "text", false, "CSS stylesheet (by extension)"),
	ft("javascript", "text/javascript", "js", []string{"js", "mjs", "cjs"}, "text", false, "JavaScript (by extension)"),
	ft("yaml", "application/yaml", "yaml", []string{"yaml", "yml"}, "text", false, "YAML (by extension)"),
	ft("toml", "application/toml", "toml", []string{"toml"}, "text", false, "TOML (by extension)"),
	// Fallbacks
	ft("text", "text/plain", "txt", []string{"txt", "text", "log"}, "", false, "Plain text (UTF-8 or UTF-16 with BOM)"),
	ft("binary", "application/octet-stream", "bin", []string{"bin"}, "", false, "Unrecognized binary data"),
	ft("empty", "application/x-empty", "", []string{}, "", false, "Empty input (zero bytes)"),
}

// All returns every file type this package knows, in the order `filetype list` prints
// them. The result is a fresh copy that the caller may modify.
func All() []FileType {
	out := make([]FileType, len(table))
	for i, t := range table {
		out[i] = t.clone()
	}
	return out
}

// ByName returns the type named name (such as "png"), and false when there is no such type.
func ByName(name string) (FileType, bool) {
	for _, t := range table {
		if t.Name == name {
			return t.clone(), true
		}
	}
	return FileType{}, false
}

// ByExtension returns the type whose extensions include ext (without the dot, any ASCII
// case), and false when there is none.
func ByExtension(ext string) (FileType, bool) {
	if ext == "" {
		return FileType{}, false
	}
	want := asciiLower(ext)
	for _, t := range table {
		if slices.Contains(t.Exts, want) {
			return t.clone(), true
		}
	}
	return FileType{}, false
}

// ExtensionOf returns the extension of fileName, lowercased and without the dot: the text
// after the last '.' of the last path component, where both '/' and '\' separate
// components. It returns "" when there is none, and for dotfiles such as ".bashrc".
func ExtensionOf(fileName string) string {
	start := strings.LastIndexAny(fileName, `/\`) + 1
	dot := strings.LastIndexByte(fileName[start:], '.')
	if dot <= 0 || start+dot == len(fileName)-1 {
		return ""
	}
	ext := asciiLower(fileName[start+dot+1:])
	if !utf8.ValidString(ext) {
		return ""
	}
	return ext
}

// asciiLower lowercases ASCII letters only; other bytes are kept as they are.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}
