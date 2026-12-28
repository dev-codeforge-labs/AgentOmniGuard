package java

import (
	"slices"
	"sort"

	"github.com/odvcencio/gotreesitter"
)

// treeIndex answers "which descendants of this node have this type" without walking the tree again.
// The rules ask that thousands of times per file, so walking made large classes take many seconds.
type treeIndex struct {
	nodes  []*gotreesitter.Node       // every node, in source (pre-order) order
	end    []int                      // end[i] is the position after the last descendant of nodes[i]
	pos    map[*gotreesitter.Node]int // node -> its position in nodes
	byType map[string][]int           // node type -> ascending positions
}

func newTreeIndex(root *gotreesitter.Node, typeOf func(*gotreesitter.Node) string) *treeIndex {
	ix := &treeIndex{pos: map[*gotreesitter.Node]int{}, byType: map[string][]int{}}
	var walk func(n *gotreesitter.Node)
	walk = func(n *gotreesitter.Node) {
		if n == nil {
			return
		}
		i := len(ix.nodes)
		ix.nodes = append(ix.nodes, n)
		ix.end = append(ix.end, 0)
		ix.pos[n] = i
		t := typeOf(n)
		ix.byType[t] = append(ix.byType[t], i)
		for c := 0; c < n.ChildCount(); c++ {
			walk(n.Child(c))
		}
		ix.end[i] = len(ix.nodes)
	}
	walk(root)
	return ix
}

// all returns the indexed nodes whose type is in types, in source order.
func (ix *treeIndex) all(types []string) []*gotreesitter.Node {
	out, _ := ix.descendants(ix.nodes[0], types)
	return out
}

// descendants returns root and its descendants whose type is in types, in source order. known is
// false when root is not part of the indexed tree.
func (ix *treeIndex) descendants(root *gotreesitter.Node, types []string) (out []*gotreesitter.Node, known bool) {
	start, ok := ix.pos[root]
	if !ok {
		return nil, false
	}
	end := ix.end[start]
	var hits []int
	for i, t := range types {
		if slices.Contains(types[:i], t) {
			continue
		}
		all := ix.byType[t]
		lo := sort.SearchInts(all, start)
		hi := lo + sort.SearchInts(all[lo:], end)
		hits = append(hits, all[lo:hi]...)
	}
	if len(types) > 1 {
		sort.Ints(hits)
	}
	for _, h := range hits {
		out = append(out, ix.nodes[h])
	}
	return out, true
}
