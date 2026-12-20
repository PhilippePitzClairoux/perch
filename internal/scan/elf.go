package scan

import (
	"bytes"
	"debug/elf"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// Traits are static properties of an executable image.
type Traits struct {
	ELF       bool   `json:"elf"`
	Packer    string `json:"packer,omitempty"`      // e.g. "UPX"
	NoSection bool   `json:"no_sections,omitempty"` // ELF without section headers
	Static    bool   `json:"static,omitempty"`
	IMASigned bool   `json:"ima_signed,omitempty"` // security.ima carries a signature
}

// imageTraits reads the ELF header and the first pages of f.
func imageTraits(f *os.File, size int64) Traits {
	var t Traits
	head := make([]byte, 4096)
	n, _ := f.ReadAt(head, 0)
	head = head[:n]
	if !bytes.HasPrefix(head, []byte("\x7fELF")) {
		return t
	}
	t.ELF = true
	// UPX puts its header right after the program headers and a copy in
	// the last bytes of the file.
	upx := []byte{'U', 'P', 'X', '!'}
	if bytes.Contains(head[:min(len(head), 1024)], upx) && tailContains(f, size, upx) {
		t.Packer = "UPX"
	}
	if ef, err := elf.NewFile(io.NewSectionReader(f, 0, size)); err == nil {
		t.NoSection = len(ef.Sections) == 0 || ef.Sections[len(ef.Sections)-1].Type == elf.SHT_NULL && len(ef.Sections) == 1
		t.Static = true
		for _, p := range ef.Progs {
			if p.Type == elf.PT_INTERP || p.Type == elf.PT_DYNAMIC {
				t.Static = false
			}
		}
		ef.Close()
	}
	buf := make([]byte, 1)
	if n, err := unix.Fgetxattr(int(f.Fd()), "security.ima", buf); err == nil || err == unix.ERANGE {
		// type 0x03 (EVM_IMA_XATTR_DIGSIG) or 0x05 (sigv3) are signatures.
		t.IMASigned = n > 0 && (buf[0] == 0x03 || buf[0] == 0x05)
	}
	return t
}

func tailContains(f *os.File, size int64, needle []byte) bool {
	if size < 1024 {
		return false
	}
	tail := make([]byte, 512)
	n, _ := f.ReadAt(tail, size-int64(len(tail)))
	return bytes.Contains(tail[:n], needle)
}

// moduleSigMagic terminates a signed kernel module.
const moduleSigMagic = "~Module signature appended~\n"

// ModuleSigned reports whether the kernel module file carries an appended
// signature. Compressed modules (.ko.xz/.zst/.gz) are signed inside the
// compressed payload and reported as unknown (false, false).
func ModuleSigned(f *os.File) (signed, known bool) {
	st, err := f.Stat()
	if err != nil || st.Size() < int64(len(moduleSigMagic)) {
		return false, err == nil
	}
	head := make([]byte, 6)
	f.ReadAt(head, 0)
	if !bytes.HasPrefix(head, []byte("\x7fELF")) {
		return false, false
	}
	tail := make([]byte, len(moduleSigMagic))
	if _, err := f.ReadAt(tail, st.Size()-int64(len(tail))); err != nil {
		return false, false
	}
	return string(tail) == moduleSigMagic, true
}

// deletedOrMemfd reports whether an exe link points at an unlinked file or
// an anonymous memory file.
func deletedOrMemfd(link string) (deleted, memfd bool) {
	return strings.HasSuffix(link, " (deleted)"), strings.HasPrefix(link, "/memfd:")
}
