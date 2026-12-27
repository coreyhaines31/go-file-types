// Package filetypes identifies a file from its leading bytes and file name and returns its
// MIME type.
//
// Identify names the type of a file from its first bytes (pass at most SniffLen) and, as a
// hint or fallback, its file name's extension. The package does no I/O.
package filetypes

// Method says how Identify decided.
type Method int

const (
	// Magic: the bytes matched a magic signature; the extension was absent, unknown or
	// disagreed.
	Magic Method = iota
	// Extension: the file name's extension alone, because no signature matched.
	Extension
	// Both: a magic signature and the extension agreed, or the extension refined the
	// signature (a ZIP named .docx, text named .json).
	Both
	// Fallback: no signature or known extension; the content looked like text, binary, or
	// was empty.
	Fallback
)

// String returns the method's lowercase name: "magic", "extension", "both" or "fallback".
func (m Method) String() string {
	switch m {
	case Magic:
		return "magic"
	case Extension:
		return "extension"
	case Both:
		return "both"
	case Fallback:
		return "fallback"
	}
	return "unknown"
}

// Match is the answer from Identify.
type Match struct {
	// Name is the short type name, such as "png"; see All.
	Name string
	// MIME is the MIME type, such as "image/png".
	MIME string
	// Ext is the canonical extension without the dot, or "" when the type has none.
	Ext string
	// Method says how the type was decided.
	Method Method
}

func matchOf(t FileType, method Method) Match {
	return Match{Name: t.Name, MIME: t.MIME, Ext: t.Ext, Method: method}
}

func named(name string, method Method) Match {
	t, ok := ByName(name)
	if !ok {
		t = FileType{Name: "binary", MIME: "application/octet-stream", Ext: "bin"}
	}
	return matchOf(t, method)
}

// Identify identifies a file from head, its leading bytes, and fileName, which may be "" or
// a path; only its extension is used. Bytes past SniffLen are ignored.
//
// A magic signature wins over a disagreeing extension. An extension is used alone when no
// signature matches. Empty input is "empty"; anything else unknown is "text" or "binary".
func Identify(head []byte, fileName string) Match {
	d := head
	if len(d) > SniffLen {
		d = d[:SniffLen]
	}
	if len(d) == 0 {
		return named("empty", Fallback)
	}
	magic := Sniff(d)
	byExt, extKnown := ByExtension(ExtensionOf(fileName))
	if magic != "" {
		if extKnown && (byExt.Name == magic || byExt.Parent == magic || (magic == "xml" && byExt.Parent == "text")) {
			return matchOf(byExt, Both)
		}
		return named(magic, Magic)
	}
	text := LooksLikeText(d)
	if extKnown {
		// Text named .json or .csv is that format; both checks agree.
		if text && (byExt.Parent == "text" || byExt.Name == "text") {
			return matchOf(byExt, Both)
		}
		return matchOf(byExt, Extension)
	}
	if text {
		return named("text", Fallback)
	}
	return named("binary", Fallback)
}

// IdentifyBytes identifies head with no file name: magic signatures and the text check only.
func IdentifyBytes(head []byte) Match {
	return Identify(head, "")
}
