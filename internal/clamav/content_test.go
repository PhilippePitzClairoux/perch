package clamav

import (
	"crypto/md5"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func loadText(t *testing.T, files map[string]string) *DB {
	t.Helper()
	dir := t.TempDir()
	for n, s := range files {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	db, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func hx(s string) string { return hex.EncodeToString([]byte(s)) }

func TestBody(t *testing.T) {
	for _, c := range []struct {
		off, sig, data string
		want           bool
	}{
		{"*", hx("evil"), "\x01 an evil file", true},
		{"*", hx("evil"), "\x01 an Evil file\x00\x00\x00", false},
		{"0", "01" + hx("evil"), "\x01evil", true},
		{"0", hx("evil"), "\x01evil\x00\x00\x00", false},
		{"EOF-4", hx("evil"), "\x01evil", true},
		{"1,3", hx("evil"), "\x01...evil", true},
		{"1,2", hx("evil"), "\x01...evil\x00\x00\x00", false},
		{"*", hx("ab") + "??" + hx("cd"), "\x01abxcd", true},
		{"*", hx("abc") + "{2-3}" + hx("def"), "\x01abc..def", true},
		{"*", hx("abc") + "{2-3}" + hx("def"), "\x01abc....def", false},
		{"*", hx("abc") + "{2-3}" + hx("def"), "\x01abc.abc..def", true}, // not from the first abc
		{"*", hx("abc") + "*" + hx("def"), "\x01def abc", false},
		{"*", hx("abc") + "*" + hx("def"), "\x01def abc def", true},
		{"*", hx("ab") + "(" + hx("X") + "|" + hx("YZ") + ")" + hx("cd"), "\x01abYZcd", true},
		{"*", hx("ab") + "!(" + hx("X") + "|" + hx("Y") + ")" + hx("cd"), "\x01abYcd\x00\x00", false},
		{"*", hx("ab") + "!(" + hx("X") + "|" + hx("Y") + ")" + hx("cd"), "\x01abZcd", true},
		{"EP+0", hx("evil"), "\x01evil", false}, // no ELF file
	} {
		db := loadText(t, map[string]string{"a.ndb": fmt.Sprintf("Bad:0:%s:%s\n", c.off, c.sig)})
		if db.Stats().Body != 1 {
			t.Fatalf("%s %s: not loaded: %+v", c.off, c.sig, db.Stats())
		}
		if _, ok, err := db.MatchContent([]byte(c.data)); ok != c.want || err != nil {
			t.Errorf("%s %s on %q: %v %v", c.off, c.sig, c.data, ok, err)
		}
	}
}

func TestLogical(t *testing.T) {
	a, b, c := hx("aaaa1"), hx("bbbb1"), hx("cccc1")
	for _, x := range []struct {
		sig, data string
		want      bool
	}{
		{"Target:0;0&1;" + a + ";" + b, "\x01aaaa1 bbbb1", true},
		{"Target:0;0&1;" + a + ";" + b, "\x01aaaa1", false},
		{"Target:0;0>1;" + a, "\x01aaaa1 aaaa1", true},
		{"Target:0;0>1;" + a, "\x01aaaa1", false},
		{"Target:0;0&1=0;" + a + ";" + b, "\x01aaaa1", true},
		{"Target:0;0&1=0;" + a + ";" + b, "\x01aaaa1 bbbb1", false},
		{"Target:0;(0|1|2)>1,2;" + a + ";" + b + ";" + c, "\x01aaaa1 cccc1", true},
		{"Target:0;(0|1|2)>1,2;" + a + ";" + b + ";" + c, "\x01aaaa1 aaaa1", false},
		{"Target:0;0;" + a + "::i", "\x01aAaA1", true},
		{"Target:0;0;" + a + "::w", "\x01a\x00a\x00a\x00a\x001\x00", true},
		{"Target:0;0;" + a + "::f", "\x01xaaaa1", false},
		{"Target:0;1;" + a + ";0/b{3}\\d/", "\x01aaaa1 bbb7", true},
		{"Target:0;1;" + a + ";0/b{3}\\d/", "\x01bbb7", false}, // the trigger is missing
		{"Target:0;0&1;" + a + ";0(>>5#il2#>258)", "\x01aaaa1\x03\x01", true},
		{"Target:0;0&1;" + a + ";0(>>5#il2#>258)", "\x01aaaa1\x02\x01", false},
		{"Target:0,FileSize:1-5;0;" + a, "\x01aaaa1\x00\x00", false},
		{"Target:7;0;" + a, "\x01aaaa1\x00\x00", false}, // not text
		{"Target:7;0;" + hx("aaaa1 b"), "#!AAAA1 \t\n B", true},
	} {
		db := loadText(t, map[string]string{"a.ldb": "Bad;Engine:81-255," + x.sig + "\n"})
		if db.Stats().Logical != 1 {
			t.Fatalf("%s: not loaded: %+v", x.sig, db.Stats())
		}
		if _, ok, err := db.MatchContent([]byte(x.data)); ok != x.want || err != nil {
			t.Errorf("%s on %q: %v %v", x.sig, x.data, ok, err)
		}
	}
}

func TestNotUsed(t *testing.T) {
	db := loadText(t, map[string]string{
		"a.ndb": "Win:1:*:" + hx("evil") + "\nNew:0:*:" + hx("evil") + ":999\nVague:0:*:??*61\n",
		"a.ldb": "Zip;Engine:81-255,Container:CL_TYPE_ZIP,Target:0;0;" + hx("evil") + "\nAlways;Engine:81-255,Target:0;0=0;" + hx("evil") +
			"\nBackref;Engine:81-255,Target:0;0&1;" + hx("evil") + ";0/(a)\\1/\nBroken;;;\n",
	})
	if s := db.Stats(); s.Other != 2 || s.Skipped != 5 || db.Len() != 0 {
		t.Fatalf("%+v", s)
	}
	if n, ok, _ := db.MatchContent([]byte("evil")); ok {
		t.Fatal(n)
	}
}

func TestWithdrawn(t *testing.T) {
	line := "Old:0:*:" + hx("evil")
	sum := md5.Sum([]byte(line))
	db := loadText(t, map[string]string{
		"a.ndb":  line + "\nGone:0:*:" + hx("wicked") + "\nOld:0:*:" + hx("nasty") + "\n",
		"z.ign2": "Gone\nOld:" + hex.EncodeToString(sum[:]) + "\n",
	})
	for data, want := range map[string]bool{"evil": false, "wicked": false, "nasty": true} {
		if _, ok, _ := db.MatchContent([]byte(data)); ok != want {
			t.Errorf("%s: %v", data, ok)
		}
	}
}

// Damaged files and signatures must not crash the scanner, which runs as root.
func FuzzMatch(f *testing.F) {
	exe, _ := os.ReadFile("/bin/true")
	f.Add(hx("ab")+"{1-4}(61|6263)*"+hx("cd"), "EP+0,9", "0&1>2|(0|1)>1,2", []byte("abaacd"))
	f.Add("(B)616263[2-4]64", "SE1", "0", exe[:min(len(exe), 4096)])
	f.Add("6162!(63|64)??6?", "SL+3", "((0))=1", []byte("\x7fELF\x02\x01"))
	f.Fuzz(func(t *testing.T, sig, off, expr string, data []byte) {
		db := New()
		db.addBody("A:6:" + off + ":" + sig)
		db.addLogical("B;Engine:81-255,Target:0;" + expr + ";" + sig + "::iwfa;0/" + sig + "/g;0(>>1#ib4#>3)")
		db.finish()
		db.MatchContent(data)
	})
}

// A stray byte must not keep a script from being compared as text.
func TestTextWithOddBytes(t *testing.T) {
	const script = "echo evil   PAYLOAD here\n"
	for name, c := range map[string]struct {
		data string
		want bool
	}{
		"plain":       {script, true},
		"zero at end": {script + "\x00", true},
		"zero first":  {"\x00" + script, true},
		"delete":      {script + "\x7f", true},
		"control":     {script + strings.Repeat("\x01", 50), true},
		"utf-16":      {"\xff\xfee\x00c\x00h\x00o\x00\n\x00", true},
		"zeros":       {script + strings.Repeat("\x00", 500), false},
		"#! zeros":    {"#!/bin/sh\n" + script + strings.Repeat("\x00", 500), true},
		"empty":       {"", false},
	} {
		if got := isText([]byte(c.data)); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}
