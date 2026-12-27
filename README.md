# go-file-types

Go library and CLI that identifies a file from its leading bytes and extension and returns the MIME type.

This is the Go version of [blood-file-types](https://github.com/coreyhaines31/blood-file-types), with the same signature table, decision rules, command and output. There is also a Rust version, [rust-file-types](https://github.com/coreyhaines31/rust-file-types).

Give it the first bytes of a file and, optionally, the file's name. It answers with a short type name (`png`), the MIME type (`image/png`), the canonical extension (`png`), and how it decided: `magic` (a byte signature matched), `extension` (only the name said), `both` (they agreed, or the name refined the signature, such as a ZIP named `.docx`), or `fallback` (no signature or known extension; the content looked like text, binary, or was empty).

It is a package other Go code imports (`github.com/coreyhaines31/go-file-types/filetypes`), plus a small command, `filetype`. There is no service, no account, no analytics, and no network access at runtime. It never executes input and never reads more than the first 64 KiB of a file.

## Supported types

Run `filetype list` (or `filetype list --json`) for the full table with every extension. Types found by magic signature:

| Group | Types (short name) |
| --- | --- |
| Images | PNG (`png`), JPEG (`jpeg`), GIF (`gif`), WebP (`webp`), BMP (`bmp`), TIFF (`tiff`), ICO (`ico`), CUR (`cur`), AVIF (`avif`), HEIC/HEIF (`heic`), Photoshop (`psd`), SVG as text (`svg`) |
| Documents | PDF (`pdf`), RTF (`rtf`), Word (`docx`), Excel (`xlsx`), PowerPoint (`pptx`), OpenDocument text, spreadsheet and presentation (`odt`, `ods`, `odp`), EPUB (`epub`) |
| Archives | ZIP (`zip`), Java archive (`jar`), Android package (`apk`), gzip (`gzip`), bzip2 (`bzip2`), XZ (`xz`), Zstandard (`zstd`), tar, POSIX ustar or GNU (`tar`), 7z (`7z`), RAR 4 and 5 (`rar`) |
| Audio | MP3, from an ID3 tag or a layer III frame sync (`mp3`), AAC in ADTS (`aac`), WAV (`wav`), FLAC, also behind an ID3 tag (`flac`), Ogg (`ogg`), Opus (`opus`), M4A (`m4a`) |
| Video | MP4 (`mp4`), QuickTime MOV (`mov`), 3GP (`3gp`), WebM (`webm`), Matroska (`mkv`), AVI (`avi`), Ogg Theora (`ogv`) |
| Fonts | WOFF (`woff`), WOFF2 (`woff2`), TrueType (`ttf`), OpenType CFF (`otf`) |
| Programs and data | WebAssembly (`wasm`), ELF (`elf`), Mach-O (`macho`), Windows PE (`exe`), Java class (`class`), SQLite 3 (`sqlite`) |
| Markup | HTML (`html`), XML (`xml`) |

Found by extension only, since they have no signature: JSON, CSV, Markdown, CSS, JavaScript, YAML and TOML. When no signature and no known extension match, the answer is `text` (`text/plain`, valid UTF-8 without NUL bytes, or UTF-16 with a byte order mark), `binary` (`application/octet-stream`), or `empty` (`application/x-empty`, for zero bytes).

### How it decides

1. Empty input is `empty`, whatever its name.
2. A magic signature wins. If the extension names the same type, the method is `both`. If the extension names a type built on the detected one (a ZIP named `.docx`, an XML file named `.svg`), that type is used and the method is `both`. A disagreeing extension is ignored: a PNG named `photo.jpg` is `png` by `magic`.
3. Without a signature, a known extension decides (`extension`). Text content with a text-format extension, such as `data.json`, is `both`.
4. Otherwise the content check answers `text` or `binary` (`fallback`).

ZIP-based formats are told apart by walking the archive's first local file headers: the stored `mimetype` entry of EPUB and OpenDocument, the `word/`, `xl/` and `ppt/` folders of Office Open XML, `META-INF/MANIFEST.MF` for JAR, and `AndroidManifest.xml` or `classes.dex` for APK.

## Build

You need Go 1.24 or newer. There are no dependencies outside the Go standard library.

```sh
git clone https://github.com/coreyhaines31/go-file-types
cd go-file-types
go vet ./...
go test ./...
go build -o bin/filetype ./cmd/filetype
sh tools/smoke.sh bin/filetype
```

Or install the command into your `GOBIN`. Until there is a release tag, pin a commit:

```sh
go install github.com/coreyhaines31/go-file-types/cmd/filetype@<commit-sha>
```

## CLI

```sh
filetype photo.jpg
# photo.jpg: image/jpeg (jpeg, .jpg, both)

filetype --json archive.bin
# [{"path":"archive.bin","name":"gzip","mime":"application/gzip","ext":"gz","method":"magic","bytes_read":8192}]

cat file | filetype -
# -: application/pdf (pdf, .pdf, magic)

cat data | filetype --name data.csv -
# -: text/csv (csv, .csv, both)

filetype list
filetype list --json
filetype --help
```

Pass several files to identify each. `-` reads stdin; `--name NAME` (or `--name=NAME`) gives stdin a file name for the extension hint. To identify a file literally named `list`, write `filetype -- list` or `filetype ./list`.

Exit status: `0` when every input was identified, `1` when an input could not be read (a missing file, a directory, no permission; the other inputs are still reported), and `2` for bad usage, such as an unknown option or no input. With `--json`, an unreadable input becomes `{"path": "...", "error": "no such file"}` in the output array.

## Library

Add the module to your project. Until there is a release tag, pin a commit:

```sh
go get github.com/coreyhaines31/go-file-types@<commit-sha>
```

Then call it:

```go
package main

import (
	"fmt"

	"github.com/coreyhaines31/go-file-types/filetypes"
)

func main() {
	m := filetypes.Identify([]byte("\x89PNG\r\n\x1a\n"), "photo.jpg")
	fmt.Println(m.Name, m.MIME, m.Method) // png image/png magic
}
```

The API:

- `filetypes.Identify(head []byte, fileName string) filetypes.Match`: `fileName` may be `""` or a path; only its extension is used. Pass at most `filetypes.SniffLen` (65536) leading bytes; bytes past it are ignored, and most types need only the first 16.
- `filetypes.IdentifyBytes(head []byte) filetypes.Match`: the same with no name.
- `filetypes.Match{Name, MIME, Ext, Method}`, where `Method` is `filetypes.Method` (`filetypes.Magic`, `Extension`, `Both`, `Fallback`) and `Method.String()` gives its lowercase name.
- `filetypes.All() []filetypes.FileType`: the whole table, as a copy. `FileType` has `Name`, `MIME`, `Ext`, `Exts`, `Parent`, `Magic` and `Description`, with JSON tags `name`, `mime`, `ext`, `exts`, `parent`, `magic` and `description`.
- `filetypes.ByName(string)` and `filetypes.ByExtension(string)` (any case, no dot) return the type and whether one was found; `filetypes.ExtensionOf(fileName)` returns a file name's lowercased extension.
- `filetypes.Sniff(head) string`: just the magic signature check, `""` when none matches; `filetypes.LooksLikeText(head) bool`: just the text check.

The `filetypes` package does no I/O, so reading files is up to you. To read a file's head, read at most `filetypes.SniffLen` bytes, for example with `io.ReadFull` into a buffer of that size. The CLI reads at most the first 64 KiB of each file with positioned reads, so file size does not matter.

## Limits of v1

- ZIP-based formats are recognized only from entries whose local headers fall inside the first 64 KiB. Past that, a ZIP is `zip` unless its extension says `docx`, `jar` and so on. A ZIP named `.docx` is reported as `docx` without checking its contents further.
- Legacy Microsoft Office files (`.doc`, `.xls`, `.ppt`, Compound File Binary), old pre-POSIX tar archives without the `ustar` magic, and MPEG-4 sub-profiles beyond the major and compatible brands listed above are not distinguished.
- An ID3 tag is read as MP3 unless FLAC follows it.
- JSON, CSV, Markdown and the other text formats are known only by extension. Text detection accepts UTF-8 and UTF-16 with a byte order mark; Latin-1 and other legacy encodings with high bytes are reported as `binary`.
- An extension is trusted when no signature matches: four random bytes named `song.mp3` are reported as `mp3` by `extension`, which the method makes visible.
- The CLI reads files with positioned reads, so a named pipe passed by path is reported as `cannot be read`; pipe it to `filetype -` instead.
- Tested on Linux x86-64. The code is portable Go, but other platforms have not been tested.

## Data source and license

The signature table is not third-party data: it is code written for this project from the formats' public specifications, and MIME types follow the IANA Media Types registry. Nothing is copied from libmagic or shared-mime-info. The table holds the same records as the Blood version's; a test checks it against that version's `filetype list --json` output, kept in [filetypes/testdata/list.json](filetypes/testdata/list.json). [filetypes/NOTICE](filetypes/NOTICE) lists the specification consulted for each format.

The project is MIT licensed; see [LICENSE](LICENSE).

## Other Go base libraries

- [go-currency](https://github.com/coreyhaines31/go-currency): looks up ISO 4217 currencies and their minor units, and rounds and formats an amount for a locale
- [go-countries](https://github.com/coreyhaines31/go-countries): normalizes country names and codes to ISO 3166 codes and lists states and provinces
- [go-language-tags](https://github.com/coreyhaines31/go-language-tags): parses and canonicalizes BCP 47 language tags and reports the language and script
- [go-units](https://github.com/coreyhaines31/go-units): converts and formats length, mass, volume, temperature, and data sizes
- [go-holidays](https://github.com/coreyhaines31/go-holidays): checks public holidays and business days for a country and adds a number of business days
- [go-recurrence](https://github.com/coreyhaines31/go-recurrence): parses an iCalendar RRULE and lists the dates it produces
- [go-slugs](https://github.com/coreyhaines31/go-slugs): turns a title into a URL slug, including accents and non-Latin scripts
- [go-cron](https://github.com/coreyhaines31/go-cron): parses a cron expression and returns the next run times
- [go-test-data](https://github.com/coreyhaines31/go-test-data): generates fake names, emails, addresses, and dates from a seed
