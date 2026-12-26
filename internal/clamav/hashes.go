package clamav

import "slices"

// anySize marks a checksum that counts for files of every size.
const anySize = 1<<32 - 1

// hashes is a sorted table of checksums. The databases hold millions, for
// which a map would need several times the memory.
type hashes[K comparable] struct {
	recs []hashRec[K]
	cmp  func(a, b *K) int
}

type hashRec[K comparable] struct {
	key  K
	size uint32
	name uint32
}

func (h *hashes[K]) add(key K, size, name uint32) {
	h.recs = append(h.recs, hashRec[K]{key, size, name})
}

func (h *hashes[K]) sort(cmp func(a, b *K) int) {
	h.cmp = cmp
	h.recs = slices.Clip(h.recs)
	slices.SortFunc(h.recs, func(a, b hashRec[K]) int { return cmp(&a.key, &b.key) })
}

func (h *hashes[K]) find(key K, size int64) (name uint32, ok bool) {
	i, _ := slices.BinarySearchFunc(h.recs, key, func(r hashRec[K], k K) int { return h.cmp(&r.key, &k) })
	for ; i < len(h.recs) && h.recs[i].key == key; i++ {
		if s := h.recs[i].size; s == anySize || int64(s) == size {
			return h.recs[i].name, true
		}
	}
	return 0, false
}

// names stores signature names one after the other, each behind its length.
type names struct {
	buf   []byte
	index map[string]uint32 // while loading: names of the last few signatures
}

func (n *names) add(s string) uint32 {
	if at, ok := n.index[s]; ok {
		return at
	}
	if len(n.index) >= 4096 || n.index == nil {
		n.index = map[string]uint32{}
	}
	if len(s) > 255 {
		s = s[:255]
	}
	at := uint32(len(n.buf))
	n.buf = append(append(n.buf, byte(len(s))), s...)
	n.index[s] = at
	return at
}

func (n *names) get(at uint32) string {
	return string(n.buf[at+1 : at+1+uint32(n.buf[at])])
}
