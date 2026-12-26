package exclude

import (
	"path/filepath"
	"testing"
)

func TestTypes(t *testing.T) {
	sig := func(s string) Subject { return Subject{Rule: "YARA_MATCH:" + s, Signature: s, Exe: "/opt/a"} }
	mem := Subject{Rule: "MEMORY_MATCH:Miner", Signature: "Miner", Exe: "/opt/a"}
	for name, c := range map[string]struct {
		e          Exclusion
		a          Subject
		match, mem bool
	}{
		"signature":                {Exclusion{Type: "signature", Signatures: []string{"miner"}}, sig("Miner"), true, false},
		"signature glob":           {Exclusion{Type: "signature", Signatures: []string{"Mi*"}}, sig("Miner"), true, false},
		"other signature":          {Exclusion{Type: "signature", Signatures: []string{"Miner"}}, sig("Bot"), false, false},
		"signature in memory":      {Exclusion{Type: "signature", Signatures: []string{"Miner"}}, mem, true, false},
		"signature, program":       {Exclusion{Type: "signature", Signatures: []string{"*"}, Exe: []string{"/opt/a"}}, sig("Miner"), true, false},
		"signature, other program": {Exclusion{Type: "signature", Signatures: []string{"*"}, Exe: []string{"/opt/b"}}, sig("Miner"), false, false},
		"signature, plain alert":   {Exclusion{Type: "signature", Signatures: []string{"*"}, Exe: []string{"/opt/a"}}, Subject{Rule: "RAW_SOCKET", Exe: "/opt/a"}, false, false},
		"memory":                   {Exclusion{Type: "memory", Exe: []string{"/opt/*"}}, mem, true, true},
		"memory, file":             {Exclusion{Type: "memory", Exe: []string{"/opt/*"}}, sig("Miner"), false, true},
		"memory, whole program":    {Exclusion{Type: "memory", Exe: []string{"/opt/*"}}, Subject{Exe: "/opt/a"}, false, true},
		"memory, other program":    {Exclusion{Type: "memory", Exe: []string{"/usr/*"}}, mem, false, false},
		"alert does not skip":      {Exclusion{Exe: []string{"/opt/a"}}, mem, true, false},
	} {
		s := NewSet([]Exclusion{c.e})
		if s.Len() != 1 {
			t.Fatalf("%s: rejected: %v", name, c.e.Validate())
		}
		if ok, _ := s.Match(c.a); ok != c.match {
			t.Errorf("%s: match %v", name, ok)
		}
		if ok := s.SkipMemory(c.a); ok != c.mem {
			t.Errorf("%s: skip memory %v", name, ok)
		}
	}
	for name, e := range map[string]Exclusion{
		"no signature":          {Type: "signature", Exe: []string{"/a"}},
		"all signatures":        {Type: "signature", Signatures: []string{"**"}},
		"rules and signatures":  {Type: "signature", Signatures: []string{"A"}, Rules: []string{"B"}},
		"signatures for alerts": {Signatures: []string{"A"}},
		"memory of everything":  {Type: "memory"},
		"memory with rules":     {Type: "memory", Rules: []string{"A"}, Exe: []string{"/a"}},
		"unknown":               {Type: "memmory", Exe: []string{"/a"}},
	} {
		if e.Validate() == nil || NewSet([]Exclusion{e}).Len() != 0 {
			t.Errorf("%s: accepted", name)
		}
	}
	p := filepath.Join(t.TempDir(), "e.yml")
	if err := Save(p, []Exclusion{{Type: "signature", Signatures: []string{"A"}}}); err != nil {
		t.Fatal(err)
	}
	if s, err := Load(p); err != nil || s.Len() != 1 || s.List()[0].Type != "signature" || s.List()[0].Signatures[0] != "A" {
		t.Errorf("%+v %v", s, err)
	}
}
