package java

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"

	"github.com/dev-codeforge-labs/agentomniguard/internal/syntax"
	"github.com/odvcencio/gotreesitter"
)

// jpaField describes one persistent (or transient) field of a JPA entity/embeddable/superclass.
type jpaField struct {
	name        string
	typeName    string // erased simple type, e.g. "Address" or "List"
	elemType    string // first generic element type for collections, e.g. "PurchaseOrder"
	isTransient bool
	isToMany    bool
	isGenerated bool
	isId        bool
}

// jpaType describes an @Entity, @MappedSuperclass, or @Embeddable in the module.
type jpaType struct {
	className  string
	entityName string // @Entity(name = "...") or className if unset
	isEntity   bool
	isMapped   bool
	isEmbed    bool
	superClass string
	fields     map[string]jpaField
}

// moduleModel holds the JPA entity model and Bean-Validation-constrained DTO set
// visible to the current file (parsed from the current file plus optional module siblings).
type moduleModel struct {
	byClassName      map[string]*jpaType // Java class simple name -> jpaType
	byEntityName     map[string]*jpaType // JPQL entity name -> jpaType (only isEntity)
	constrainedTypes map[string]bool     // simple class/record names with Bean Validation constraints
}

var beanValidationAnns = map[string]bool{
	"NotNull": true, "NotBlank": true, "NotEmpty": true, "Size": true,
	"Min": true, "Max": true, "DecimalMin": true, "DecimalMax": true,
	"Positive": true, "PositiveOrZero": true, "Negative": true, "NegativeOrZero": true,
	"Email": true, "Pattern": true, "Digits": true, "Past": true, "PastOrPresent": true,
	"Future": true, "FutureOrPresent": true, "AssertTrue": true, "AssertFalse": true,
	"Valid": true, "CreditCardNumber": true, "URL": true, "Range": true, "Length": true,
}

func buildModuleModel(jf *javaFile, projectRoot string) *moduleModel {
	mm := &moduleModel{
		byClassName:      make(map[string]*jpaType),
		byEntityName:     make(map[string]*jpaType),
		constrainedTypes: make(map[string]bool),
	}
	mm.indexJavaFile(jf)

	// When analyzing inside a real project on disk, scan sibling .java files in the stack root
	// (capped to keep post-edit fast and bounded).
	scanRoot := projectRoot
	if jf.stack != nil && jf.stack.AbsRoot != "" {
		scanRoot = jf.stack.AbsRoot
	}
	if scanRoot != "" {
		if info, err := os.Stat(scanRoot); err == nil && info.IsDir() {
			scanned := 0
			_ = filepath.WalkDir(scanRoot, func(path string, de os.DirEntry, err error) error {
				if err != nil {
					return nil
				}
				if de.IsDir() {
					n := de.Name()
					if n == ".git" || n == "target" || n == "build" || n == "node_modules" || n == ".agentomniguard" || n == "test" {
						return filepath.SkipDir
					}
					return nil
				}
				if !strings.EqualFold(filepath.Ext(path), ".java") {
					return nil
				}
				if scanned >= 400 {
					return filepath.SkipAll
				}
				data, err := os.ReadFile(path)
				if err != nil {
					return nil
				}
				// Fast byte prefilter before parsing: only parse files with JPA or Bean Validation annotations.
				s := string(data)
				if !strings.Contains(s, "@Entity") && !strings.Contains(s, "@MappedSuperclass") &&
					!strings.Contains(s, "@Embeddable") && !strings.Contains(s, "validation.constraints") &&
					!strings.Contains(s, "@NotNull") && !strings.Contains(s, "@NotBlank") &&
					!strings.Contains(s, "@NotEmpty") && !strings.Contains(s, "@Min") && !strings.Contains(s, "@Max") && !strings.Contains(s, "@Size") {
					return nil
				}
				scanned++
				tree, err := syntax.Parse(syntax.LangJava, data)
				if err != nil {
					return nil
				}
				defer tree.Close()
				if tree.HasError() {
					return nil
				}
				sub := newJavaFile(path, data, tree, false, jf.stack, jf.cfg)
				mm.indexJavaFile(sub)
				return nil
			})
		}
	}

	return mm
}

func (mm *moduleModel) indexJavaFile(jf *javaFile) {
	for _, cls := range jf.descendantsOfType(jf.tree.Root(), "class_declaration", "record_declaration") {
		nameNode := jf.childByField(cls, "name")
		if nameNode == nil {
			continue
		}
		clsName := jf.text(nameNode)
		isRecord := jf.nodeType(cls) == "record_declaration"

		// Check Bean Validation constraints on fields / record components / getters.
		if jf.typeHasValidationConstraints(cls) {
			mm.constrainedTypes[clsName] = true
		}

		isEntity := jf.hasAnnotation(cls, "Entity")
		isMapped := jf.hasAnnotation(cls, "MappedSuperclass")
		isEmbed := jf.hasAnnotation(cls, "Embeddable")
		if !isEntity && !isMapped && !isEmbed {
			continue
		}

		entityName := clsName
		if isEntity {
			for _, a := range jf.annotationsOf(cls) {
				if a.name == "Entity" {
					if custom := extractAnnotationStringAttr(a.text, "name"); custom != "" {
						entityName = custom
					}
				}
			}
		}

		superName := ""
		if !isRecord {
			if sc := jf.childByField(cls, "superclass"); sc != nil {
				// superclass node looks like `extends BaseEntity`
				st := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(jf.text(sc)), "extends"))
				superName = simpleType(st)
			}
		}

		jt := &jpaType{
			className:  clsName,
			entityName: entityName,
			isEntity:   isEntity,
			isMapped:   isMapped,
			isEmbed:    isEmbed,
			superClass: superName,
			fields:     make(map[string]jpaField),
		}

		for _, f := range jf.descendantsOfType(cls, "field_declaration") {
			if jf.ancestorOfType(f, "class_declaration", "record_declaration") != cls {
				continue
			}
			if jf.hasModifier(f, "static") {
				continue
			}
			tn := jf.childByField(f, "type")
			if tn == nil {
				continue
			}
			rawT := jf.text(tn)
			simpT := simpleType(rawT)
			elemT := extractGenericArg(rawT, 0)
			if simpT == "Map" {
				if v := extractGenericArg(rawT, 1); v != "" {
					elemT = v
				}
			}
			isTrans := jf.hasModifier(f, "transient") || jf.hasAnnotation(f, "Transient")
			isToMany := jf.hasAnnotation(f, "OneToMany", "ManyToMany")
			isGen := jf.hasAnnotation(f, "GeneratedValue")
			isID := jf.hasAnnotation(f, "Id", "EmbeddedId")
			for _, d := range jf.childrenOfType(f, "variable_declarator") {
				if nn := jf.childByField(d, "name"); nn != nil {
					fn := jf.text(nn)
					jt.fields[fn] = jpaField{
						name:        fn,
						typeName:    simpT,
						elemType:    elemT,
						isTransient: isTrans,
						isToMany:    isToMany,
						isGenerated: isGen,
						isId:        isID,
					}
				}
			}
		}

		mm.byClassName[clsName] = jt
		if isEntity {
			mm.byEntityName[entityName] = jt
		}
	}
}

func (jf *javaFile) typeHasValidationConstraints(cls *gotreesitter.Node) bool {
	// Fields
	for _, f := range jf.descendantsOfType(cls, "field_declaration") {
		if jf.ancestorOfType(f, "class_declaration", "record_declaration") != cls {
			continue
		}
		for _, a := range jf.annotationsOf(f) {
			if beanValidationAnns[a.name] {
				return true
			}
		}
	}
	// Record components (formal_parameters on record_declaration)
	if jf.nodeType(cls) == "record_declaration" {
		if params := jf.childByField(cls, "parameters"); params != nil {
			for _, fp := range jf.descendantsOfType(params, "formal_parameter") {
				for _, a := range jf.annotationsOf(fp) {
					if beanValidationAnns[a.name] {
						return true
					}
				}
			}
		}
	}
	// Getter methods
	for _, m := range jf.descendantsOfType(cls, "method_declaration") {
		if jf.ancestorOfType(m, "class_declaration", "record_declaration") != cls {
			continue
		}
		for _, a := range jf.annotationsOf(m) {
			if beanValidationAnns[a.name] {
				return true
			}
		}
	}
	return false
}

// allFields returns the merged map of fields for jt including inherited @MappedSuperclass/superclass fields.
func (mm *moduleModel) allFields(jt *jpaType) map[string]jpaField {
	res := make(map[string]jpaField)
	visited := make(map[string]bool)
	var collect func(cur *jpaType)
	collect = func(cur *jpaType) {
		if cur == nil || visited[cur.className] {
			return
		}
		visited[cur.className] = true
		if cur.superClass != "" {
			if sup, ok := mm.byClassName[cur.superClass]; ok {
				collect(sup)
			}
		}
		for k, v := range cur.fields {
			res[k] = v
		}
	}
	collect(jt)
	return res
}

type propStatus int

const (
	propFound propStatus = iota
	propUnknown
	propTransient
	propOpaque // traversed into a type outside our known JPA model (stay silent)
)

var jpqlCollectionPseudoProps = map[string]bool{
	"size": true, "elements": true, "indices": true, "index": true, "key": true, "value": true,
}

var scalarJavaTypes = map[string]bool{
	"String": true, "Boolean": true, "boolean": true,
	"Byte": true, "byte": true, "Short": true, "short": true,
	"Integer": true, "int": true, "Long": true, "long": true,
	"Float": true, "float": true, "Double": true, "double": true,
	"Character": true, "char": true, "BigDecimal": true, "BigInteger": true,
	"UUID": true, "Instant": true, "LocalDate": true, "LocalDateTime": true,
	"LocalTime": true, "OffsetDateTime": true, "ZonedDateTime": true, "Date": true,
	"Timestamp": true, "Duration": true, "Period": true,
}

// resolveDottedPath resolves a dot-separated JPQL path like ["address", "zipCode"] starting from jt.
func (mm *moduleModel) resolveDottedPath(jt *jpaType, parts []string) (propStatus, string, *jpaType) {
	cur := jt
	for i, p := range parts {
		if cur == nil {
			return propOpaque, "", nil
		}
		fields := mm.allFields(cur)
		f, ok := fields[p]
		if !ok {
			return propUnknown, p, cur
		}
		if f.isTransient {
			return propTransient, p, cur
		}
		// Hibernate/JPQL collection pseudo-properties like `c.orders.size`
		if i+1 == len(parts)-1 && (f.isToMany || f.typeName == "List" || f.typeName == "Set" || f.typeName == "Collection" || f.typeName == "Map") && jpqlCollectionPseudoProps[parts[i+1]] {
			return propFound, parts[i+1], nil
		}
		nextType := mm.targetJPAType(f)
		if i == len(parts)-1 {
			return propFound, p, nextType
		}
		if nextType == nil {
			return propOpaque, p, nil
		}
		cur = nextType
	}
	return propFound, "", cur
}

// resolveDerivedPath resolves a Spring Data derived-query property segment like
// "FirstName", "AddressZipCode", "Address_ZipCode", or "OrdersNumber" against jt.
func (mm *moduleModel) resolveDerivedPath(jt *jpaType, segment string) (propStatus, string) {
	if jt == nil || segment == "" {
		return propOpaque, ""
	}
	// Underscore explicit traversal: Address_ZipCode -> ["Address", "ZipCode"]
	if strings.Contains(segment, "_") {
		rawParts := strings.Split(segment, "_")
		cur := jt
		for i, rp := range rawParts {
			if rp == "" {
				continue
			}
			st, bad, next := mm.resolveCamelSegment(cur, rp, i == len(rawParts)-1)
			if st != propFound {
				return st, bad
			}
			if i < len(rawParts)-1 {
				if next == nil {
					return propOpaque, ""
				}
				cur = next
			}
		}
		return propFound, ""
	}
	st, bad, _ := mm.resolveCamelSegment(jt, segment, true)
	return st, bad
}

func (mm *moduleModel) resolveCamelSegment(cur *jpaType, seg string, final bool) (propStatus, string, *jpaType) {
	if cur == nil {
		return propOpaque, "", nil
	}
	fields := mm.allFields(cur)
	lowerFirst := lowerFirstRune(seg)

	// 1. Exact match on full segment (with lowercased first char, e.g. "FirstName" -> "firstName", or exact "URL").
	if f, ok := fields[lowerFirst]; ok {
		if f.isTransient {
			return propTransient, lowerFirst, nil
		}
		return propFound, lowerFirst, mm.targetJPAType(f)
	}
	if f, ok := fields[seg]; ok {
		if f.isTransient {
			return propTransient, seg, nil
		}
		return propFound, seg, mm.targetJPAType(f)
	}

	// 2. Greedy camelCase prefix split (longest prefix matching a known field of cur, like Spring Data's PropertyPath).
	// Find uppercase split boundaries inside seg (from right to left for longest-first match).
	var boundaries []int
	for i := 1; i < len(seg); i++ {
		if seg[i] >= 'A' && seg[i] <= 'Z' {
			boundaries = append(boundaries, i)
		}
	}
	for b := len(boundaries) - 1; b >= 0; b-- {
		idx := boundaries[b]
		head := lowerFirstRune(seg[:idx])
		tail := seg[idx:]
		if f, ok := fields[head]; ok {
			if f.isTransient {
				return propTransient, head, nil
			}
			next := mm.targetJPAType(f)
			if next == nil {
				// Scalar leaf fields (String, int, Instant, etc.) cannot have nested properties;
				// unknown non-scalar types outside our entity model stay opaque (zero FP).
				if scalarJavaTypes[f.typeName] {
					return propUnknown, lowerFirst, nil
				}
				return propOpaque, "", nil
			}
			return mm.resolveCamelSegment(next, tail, final)
		}
	}

	return propUnknown, lowerFirst, nil
}

func (mm *moduleModel) targetJPAType(f jpaField) *jpaType {
	if t, ok := mm.byClassName[f.typeName]; ok {
		return t
	}
	if f.elemType != "" {
		if t, ok := mm.byClassName[f.elemType]; ok {
			return t
		}
	}
	return nil
}

// closestEntityName finds a known JPQL entity name within Levenshtein distance <= maxDist (case-sensitive).
func (mm *moduleModel) closestEntityName(name string, maxDist int) (string, bool) {
	best := ""
	bestD := maxDist + 1
	for en := range mm.byEntityName {
		d := levenshtein(name, en)
		if d > 0 && d < bestD {
			bestD = d
			best = en
		}
	}
	return best, best != ""
}

func levenshtein(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	la, lb := len(ra), len(rb)
	if la == 0 {
		return lb
	}
	if lb == 0 {
		return la
	}
	prev := make([]int, lb+1)
	cur := make([]int, lb+1)
	for j := 0; j <= lb; j++ {
		prev[j] = j
	}
	for i := 1; i <= la; i++ {
		cur[0] = i
		for j := 1; j <= lb; j++ {
			cost := 0
			if ra[i-1] != rb[j-1] {
				cost = 1
			}
			cur[j] = minInt(minInt(cur[j-1]+1, prev[j]+1), prev[j-1]+cost)
		}
		prev, cur = cur, prev
	}
	return prev[lb]
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func lowerFirstRune(s string) string {
	if s == "" {
		return ""
	}
	r := []rune(s)
	r[0] = unicode.ToLower(r[0])
	return string(r)
}

func extractGenericArg(rawType string, index int) string {
	start := strings.IndexByte(rawType, '<')
	end := strings.LastIndexByte(rawType, '>')
	if start < 0 || end <= start {
		return ""
	}
	inner := rawType[start+1 : end]
	// Split top-level commas ignoring nested <...>
	var parts []string
	depth := 0
	last := 0
	for i := 0; i < len(inner); i++ {
		switch inner[i] {
		case '<':
			depth++
		case '>':
			depth--
		case ',':
			if depth == 0 {
				parts = append(parts, strings.TrimSpace(inner[last:i]))
				last = i + 1
			}
		}
	}
	parts = append(parts, strings.TrimSpace(inner[last:]))
	if index < 0 || index >= len(parts) {
		return ""
	}
	return simpleType(parts[index])
}

var reAnnStringAttr = regexp.MustCompile(`(\w+)\s*=\s*"([^"]*)"`)

func extractAnnotationStringAttr(annText, attr string) string {
	for _, m := range reAnnStringAttr.FindAllStringSubmatch(annText, -1) {
		if m[1] == attr {
			return m[2]
		}
	}
	return ""
}
