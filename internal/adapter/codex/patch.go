package codex

import (
	"strings"

	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
)

const (
	prefixAdd    = "*** Add File:"
	prefixUpdate = "*** Update File:"
	prefixDelete = "*** Delete File:"
	prefixMoveTo = "*** Move to:"
)

// PatchFileOp represents one file operation parsed from a Codex apply_patch envelope.
type PatchFileOp struct {
	Type      model.ChangeType
	Path      string
	MovedTo   string
	Fragments []model.EditFragment
}

// ParseApplyPatch parses the Codex apply_patch envelope leniently, recovering
// all touched files and ordered hunk fragments.
func ParseApplyPatch(patch string) []PatchFileOp {
	if strings.TrimSpace(patch) == "" {
		return nil
	}
	text := strings.ReplaceAll(patch, "\r\n", "\n")
	text = strings.TrimSuffix(text, "\n")

	var ops []PatchFileOp
	var cur *patchBuilder

	flush := func() {
		if cur != nil && cur.path != "" {
			ops = append(ops, cur.build())
		}
		cur = nil
	}

	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSuffix(rawLine, "\r")
		switch {
		case strings.HasPrefix(line, prefixAdd):
			flush()
			cur = &patchBuilder{changeType: model.ChangeAdd, path: strings.TrimSpace(strings.TrimPrefix(line, prefixAdd))}
		case strings.HasPrefix(line, prefixUpdate):
			flush()
			cur = &patchBuilder{changeType: model.ChangeUpdate, path: strings.TrimSpace(strings.TrimPrefix(line, prefixUpdate))}
		case strings.HasPrefix(line, prefixDelete):
			flush()
			cur = &patchBuilder{changeType: model.ChangeDelete, path: strings.TrimSpace(strings.TrimPrefix(line, prefixDelete))}
		case strings.HasPrefix(line, prefixMoveTo):
			if cur != nil && cur.changeType == model.ChangeUpdate {
				cur.movedTo = strings.TrimSpace(strings.TrimPrefix(line, prefixMoveTo))
			}
		case strings.HasPrefix(line, "***"):
			if cur != nil {
				cur.closeHunk()
			}
		default:
			if cur != nil && cur.acceptsHunks() {
				cur.hunkLine(line)
			}
		}
	}
	flush()
	return ops
}

type patchBuilder struct {
	changeType model.ChangeType
	path       string
	movedTo    string
	fragments  []model.EditFragment
	inHunk     bool
	oldLines   []string
	newLines   []string
}

func (b *patchBuilder) acceptsHunks() bool { return b.changeType == model.ChangeUpdate }

func (b *patchBuilder) openHunk() {
	b.inHunk = true
	b.oldLines = nil
	b.newLines = nil
}

func (b *patchBuilder) closeHunk() {
	if b.inHunk && (len(b.oldLines) > 0 || len(b.newLines) > 0) {
		b.fragments = append(b.fragments, model.EditFragment{
			OldText: strings.Join(b.oldLines, "\n"),
			NewText: strings.Join(b.newLines, "\n"),
		})
	}
	b.inHunk = false
	b.oldLines = nil
	b.newLines = nil
}

func (b *patchBuilder) hunkLine(line string) {
	if strings.HasPrefix(line, "@@") {
		b.closeHunk()
		b.openHunk()
		return
	}
	var prefix byte = ' '
	var content string
	if len(line) > 0 {
		prefix = line[0]
		content = line[1:]
	}
	if prefix != ' ' && prefix != '-' && prefix != '+' {
		return
	}
	if line == "" && !b.inHunk {
		return
	}
	if !b.inHunk {
		b.openHunk()
	}
	if prefix == ' ' || prefix == '-' {
		b.oldLines = append(b.oldLines, content)
	}
	if prefix == ' ' || prefix == '+' {
		b.newLines = append(b.newLines, content)
	}
}

func (b *patchBuilder) build() PatchFileOp {
	b.closeHunk()
	if b.changeType == model.ChangeUpdate && b.movedTo != "" {
		return PatchFileOp{
			Type:      model.ChangeMove,
			Path:      b.path,
			MovedTo:   b.movedTo,
			Fragments: b.fragments,
		}
	}
	var frags []model.EditFragment
	if b.acceptsHunks() {
		frags = b.fragments
	}
	return PatchFileOp{
		Type:      b.changeType,
		Path:      b.path,
		Fragments: frags,
	}
}
