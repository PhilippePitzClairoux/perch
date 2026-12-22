package attest

import "testing"

// A chain resumed from a checkpoint continues the same sequence and hash chain,
// and a single verifier accepts the entries from before and after the restart.
func TestCheckpointResume(t *testing.T) {
	seed := mustSeed(t)
	v, _ := NewVerifier(seed, nil)

	c1, _ := NewChain(seed, Options{})
	var all []Entry
	for i := 0; i < 3; i++ {
		e, _ := c1.Append(payload(i))
		all = append(all, e)
	}
	cp := c1.Checkpoint()
	c1.Close()
	if cp.Seq != 3 {
		t.Fatalf("checkpoint seq = %d, want 3", cp.Seq)
	}

	// Simulate a restart: resume from the checkpoint.
	c2 := ResumeChain(cp, Options{})
	for i := 3; i < 6; i++ {
		e, _ := c2.Append(payload(i))
		all = append(all, e)
	}

	for _, e := range all {
		if err := v.Verify(e); err != nil {
			t.Fatalf("verify seq %d across restart: %v", e.Seq, err)
		}
	}
	if v.Next() != 6 {
		t.Fatalf("next seq = %d, want 6", v.Next())
	}
}
