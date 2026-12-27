// Command filetype identifies files from their leading bytes and extension.
package main

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"syscall"

	"github.com/coreyhaines31/go-file-types/filetypes"
)

const version = "0.1.0"

const usage = `filetype: identify files from their leading bytes and extension

Usage:
  filetype [--json] [--name NAME] FILE...   identify each FILE (- reads stdin)
  filetype list [--json]                    list every type filetype knows
  filetype --help | --version

Options:
  --json         print JSON instead of text
  --name NAME    file name to use as the extension hint for stdin
  -h, --help     print this help
  -V, --version  print the version

Only the first 65536 bytes of each input are read. Nothing is executed or sent anywhere.

Exit status: 0 when every input was identified, 1 when an input could not be read,
2 for bad usage.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// request is what the command line asked for.
type request struct {
	help, version, list, json bool
	name                      string
	paths                     []string
	bad                       string
}

// parse reads the arguments. The flag package does not fit: options may follow file names,
// "list" is a subcommand only as the first operand, and "--" ends the options.
func parse(args []string) request {
	var r request
	optionsDone := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case optionsDone || a == "-" || !strings.HasPrefix(a, "-"):
			if len(r.paths) == 0 && !r.list && a == "list" && !optionsDone {
				r.list = true
			} else {
				r.paths = append(r.paths, a)
			}
		case a == "--":
			optionsDone = true
		case a == "-h" || a == "--help":
			r.help = true
		case a == "-V" || a == "--version":
			r.version = true
		case a == "--json":
			r.json = true
		case a == "--name":
			if i+1 >= len(args) {
				r.bad = "--name needs a value"
				return r
			}
			i++
			r.name = args[i]
		case strings.HasPrefix(a, "--name="):
			r.name = strings.TrimPrefix(a, "--name=")
		default:
			r.bad = "unknown option: " + a
			return r
		}
	}
	return r
}

// run runs filetype with args (without the program name) and returns the exit status.
func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	r := parse(args)
	usageError := func(msg string) int {
		io.WriteString(stderr, "filetype: "+msg+"\nTry 'filetype --help'.\n")
		return 2
	}
	write := func(s string) int {
		if _, err := io.WriteString(stdout, s); err != nil {
			return 1
		}
		return 0
	}
	switch {
	case r.bad != "":
		return usageError(r.bad)
	case r.help:
		return write(usage)
	case r.version:
		return write("filetype " + version + "\n")
	case r.list:
		if len(r.paths) > 0 {
			return usageError("list takes no files")
		}
		return write(listOutput(r.json))
	case len(r.paths) == 0:
		return usageError("no input files (use - for stdin)")
	}

	status := 0
	var out strings.Builder
	var items []string
	for _, p := range r.paths {
		var head []byte
		var err error
		name := p
		if p == "-" {
			head, err = readStdin(stdin)
			name = r.name
		} else {
			head, err = readHead(p)
		}
		if err != nil {
			why := reason(err)
			io.WriteString(stderr, "filetype: "+p+": "+why+"\n")
			items = append(items, `{"path":`+quote(p)+`,"error":`+quote(why)+`}`)
			status = 1
			continue
		}
		m := filetypes.Identify(head, name)
		if r.json {
			items = append(items, `{"path":`+quote(p)+`,"name":`+quote(m.Name)+`,"mime":`+quote(m.MIME)+
				`,"ext":`+quote(m.Ext)+`,"method":`+quote(m.Method.String())+`,"bytes_read":`+strconv.Itoa(len(head))+`}`)
			continue
		}
		ext := ""
		if m.Ext != "" {
			ext = "." + m.Ext + ", "
		}
		out.WriteString(p + ": " + m.MIME + " (" + m.Name + ", " + ext + m.Method.String() + ")\n")
	}
	if r.json {
		out.WriteString("[" + strings.Join(items, ",") + "]\n")
	}
	if write(out.String()) != 0 {
		return 1
	}
	return status
}

// reason names why a file could not be read, in the words the output uses.
func reason(err error) string {
	var errno syscall.Errno
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "no such file"
	case !errors.As(err, &errno):
		return "cannot be read"
	case errno == syscall.EACCES:
		return "permission denied"
	case errno == syscall.EPERM:
		return "operation not permitted"
	case errno == syscall.EISDIR:
		return "is a directory"
	case errno == syscall.ENOTDIR:
		return "a path component is not a directory"
	case errno == syscall.EINVAL:
		return "not a regular file"
	}
	return "cannot be read"
}

// readHead returns the first SniffLen bytes of the file at path. It refuses directories and
// never reads past the sniff window, so a huge file costs one small read.
func readHead(path string) ([]byte, error) {
	f, err := openNonBlocking(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if st.IsDir() {
		return nil, &fs.PathError{Op: "read", Path: path, Err: syscall.EISDIR}
	}
	// Positioned reads, as the Blood version does: a pipe or socket cannot be read this way.
	buf := make([]byte, filetypes.SniffLen)
	n, err := f.ReadAt(buf, 0)
	if err != nil && err != io.EOF {
		return nil, err
	}
	return buf[:n], nil
}

// readStdin returns up to SniffLen bytes from stdin and stops reading once it has them.
func readStdin(stdin io.Reader) ([]byte, error) {
	buf := make([]byte, filetypes.SniffLen)
	n, err := io.ReadFull(stdin, buf)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return nil, err
	}
	return buf[:n], nil
}

func listOutput(asJSON bool) string {
	types := filetypes.All()
	if asJSON {
		// The table holds only plain ASCII, so encoding/json writes it as Blood does.
		b, err := json.Marshal(types)
		if err != nil {
			panic(err)
		}
		return string(b) + "\n"
	}
	nameW, mimeW := 0, 0
	for _, t := range types {
		nameW = max(nameW, len(t.Name))
		mimeW = max(mimeW, len(t.MIME))
	}
	var out strings.Builder
	for _, t := range types {
		out.WriteString(pad(t.Name, nameW+2) + pad(t.MIME, mimeW+2) + strings.Join(t.Exts, ", ") + "\n")
	}
	return out.String()
}

func pad(s string, width int) string {
	if len(s) >= width {
		return s
	}
	return s + strings.Repeat(" ", width-len(s))
}

// quote returns s as a JSON string the way the Blood version writes one: only '"', '\' and
// control characters are escaped, HTML characters and U+2028/U+2029 are left as they are,
// and invalid UTF-8 becomes U+FFFD.
func quote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range strings.ToValidUTF8(s, "�") {
		switch {
		case r == '"':
			b.WriteString(`\"`)
		case r == '\\':
			b.WriteString(`\\`)
		case r == '\b':
			b.WriteString(`\b`)
		case r == '\f':
			b.WriteString(`\f`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20:
			b.WriteString(`\u00`)
			b.WriteByte("0123456789abcdef"[r>>4])
			b.WriteByte("0123456789abcdef"[r&0xf])
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}
