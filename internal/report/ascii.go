package report

import "strings"

// FoldASCII converts text to printable ASCII: common Latin diacritics and
// typographic punctuation are folded to ASCII equivalents; any remaining
// non-ASCII rune becomes '?'. Newlines and tabs are preserved.
func FoldASCII(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\n' || r == '\r' || r == '\t' || (r >= 0x20 && r <= 0x7E) {
			b.WriteRune(r)
			continue
		}
		if rep, ok := asciiFoldTable[r]; ok {
			b.WriteString(rep)
		} else {
			b.WriteByte('?')
		}
	}
	return b.String()
}

var asciiFoldTable = map[rune]string{
	// Accented Latin lowercase & uppercase
	'á': "a", 'à': "a", 'â': "a", 'ä': "a", 'ã': "a", 'å': "a",
	'Á': "A", 'À': "A", 'Â': "A", 'Ä': "A", 'Ã': "A", 'Å': "A",
	'é': "e", 'è': "e", 'ê': "e", 'ë': "e",
	'É': "E", 'È': "E", 'Ê': "E", 'Ë': "E",
	'í': "i", 'ì': "i", 'î': "i", 'ï': "i",
	'Í': "I", 'Ì': "I", 'Î': "I", 'Ï': "I",
	'ó': "o", 'ò': "o", 'ô': "o", 'ö': "o", 'õ': "o", 'ø': "o",
	'Ó': "O", 'Ò': "O", 'Ô': "O", 'Ö': "O", 'Õ': "O", 'Ø': "O",
	'ú': "u", 'ù': "u", 'û': "u", 'ü': "u",
	'Ú': "U", 'Ù': "U", 'Û': "U", 'Ü': "U",
	'ñ': "n", 'Ñ': "N",
	'ç': "c", 'Ç': "C",
	'ý': "y", 'ÿ': "y", 'Ý': "Y",
	'ß': "ss",
	// Common typographic punctuation
	'\u2018': "'", '\u2019': "'",
	'\u201C': "\"", '\u201D': "\"",
	'\u2013': "-", '\u2014': "-",
	'\u2026': "...",
	'\u00A0': " ",
	'\u2192': "->", '\u2190': "<-",
}
