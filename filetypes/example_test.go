package filetypes_test

import (
	"fmt"

	"github.com/coreyhaines31/go-file-types/filetypes"
)

func ExampleIdentify() {
	m := filetypes.Identify([]byte("\x89PNG\r\n\x1a\n"), "photo.jpg")
	fmt.Println(m.Name, m.MIME, m.Method)
	// Output: png image/png magic
}
