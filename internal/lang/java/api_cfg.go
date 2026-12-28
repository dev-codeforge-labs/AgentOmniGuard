package java

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/dev-codeforge-labs/agentomniguard/internal/lang"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
	"github.com/dev-codeforge-labs/agentomniguard/internal/syntax"
	"github.com/odvcencio/gotreesitter"
	"gopkg.in/yaml.v3"
)

// APIAndConfigDeepAnalyzer runs END_OF_TURN Java contract compatibility checks
// (AOG-API-001..004) and Spring configuration key verification (AOG-CFG-002).
type APIAndConfigDeepAnalyzer struct{}

// NewAPIAndConfigDeepAnalyzer constructs the Java API & config deep analyzer.
func NewAPIAndConfigDeepAnalyzer() *APIAndConfigDeepAnalyzer {
	return &APIAndConfigDeepAnalyzer{}
}

func (*APIAndConfigDeepAnalyzer) Name() string { return "java-api-and-config" }

func (a *APIAndConfigDeepAnalyzer) Analyze(_ context.Context, req lang.DeepRequest) ([]model.Finding, []string, error) {
	var findings []model.Finding

	// Parse changed main Java files (both baseline and current) once.
	type filePair struct {
		rel  string
		base *javaFile
		cur  *javaFile
	}
	var pairs []filePair
	var treesToClose []*syntax.ParsedTree
	defer func() {
		for _, t := range treesToClose {
			t.Close()
		}
	}()

	javaAn := Analyzer{}
	for _, rel := range req.ChangedFiles {
		if !strings.EqualFold(filepath.Ext(rel), ".java") || javaAn.IsTestFile(rel, nil) {
			continue
		}
		abs := filepath.Join(req.ProjectRoot, filepath.FromSlash(rel))
		curBytes, err := os.ReadFile(abs)
		if err != nil {
			continue
		}
		ct, err := syntax.Parse(syntax.LangJava, curBytes)
		if err != nil || ct.HasError() {
			if ct != nil {
				ct.Close()
			}
			continue
		}
		treesToClose = append(treesToClose, ct)
		cf := newJavaFile(rel, curBytes, ct, false, nil, req.Config)

		var bf *javaFile
		if baseText, ok := req.Baselines[rel]; ok && strings.TrimSpace(baseText) != "" {
			if bt, err := syntax.Parse(syntax.LangJava, []byte(baseText)); err == nil && !bt.HasError() {
				treesToClose = append(treesToClose, bt)
				bf = newJavaFile(rel, []byte(baseText), bt, false, nil, req.Config)
			} else if bt != nil {
				bt.Close()
			}
		}
		pairs = append(pairs, filePair{rel: rel, base: bf, cur: cf})
	}

	if len(pairs) == 0 {
		return nil, nil, nil
	}

	// Collect all current HTTP endpoints across changed controllers so moving an endpoint
	// from one changed controller to another is not reported as removed (AOG-API-002).
	allCurEndpoints := make(map[string]bool)
	controllerDTOTypes := make(map[string]bool)
	for _, p := range pairs {
		for _, ep := range extractControllerEndpoints(p.cur) {
			allCurEndpoints[ep.key()] = true
			for _, dt := range ep.dtoTypes {
				controllerDTOTypes[dt] = true
			}
		}
	}

	// 1. AOG-API-001 (Public API), AOG-API-002 (HTTP endpoints), AOG-API-003 (New required param), AOG-API-004 (JSON fields)
	for _, p := range pairs {
		if p.base == nil {
			continue
		}
		findings = append(findings, checkAPI001PublicSignature(p.base, p.cur, req.Config)...)
		findings = append(findings, checkAPI002And003HTTPContract(p.base, p.cur, allCurEndpoints)...)
		findings = append(findings, checkAPI004JSONFields(p.base, p.cur, controllerDTOTypes)...)
	}

	// 2. AOG-CFG-002 (Spring @Value / @ConfigurationProperties keys not defined in application*.yml/properties)
	definedKeys, hasConfigFiles := collectSpringConfigKeys(req.ProjectRoot)
	if hasConfigFiles {
		for _, p := range pairs {
			findings = append(findings, checkCFG002UndefinedConfigKeys(p.base, p.cur, definedKeys)...)
		}
	}

	return findings, nil, nil
}

// --- AOG-API-001: Public API signature changed or removed ---

func checkAPI001PublicSignature(bf, cf *javaFile, cfg interface { /* *config.Config */
}) []model.Finding {
	// Respect api.publicPackages if configured; otherwise check public classes/interfaces in changed files.
	if cf.cfg != nil && len(cf.cfg.API.PublicPackages) > 0 {
		pkgPath := strings.ReplaceAll(bf.pkg, ".", "/")
		matched := false
		for _, pat := range cf.cfg.API.PublicPackages {
			if matchPackageGlob(pat, pkgPath) {
				matched = true
				break
			}
		}
		if !matched {
			return nil
		}
	}

	baseSigs := extractPublicSignatures(bf)
	curSigs := extractPublicSignatures(cf)

	var out []model.Finding
	for sig, line := range baseSigs {
		if _, ok := curSigs[sig]; !ok {
			out = append(out, cf.makeFindingAt("AOG-API-001", "Public API changed",
				model.CategoryAPICompatibility, model.SeverityMajor, line, 1, line,
				fmt.Sprintf("Public signature removed or changed: %s", sig),
				"Keep the old public signature (optionally @Deprecated delegating to the new one) or update all consumers."))
		}
	}
	return out
}

func extractPublicSignatures(jf *javaFile) map[string]int {
	sigs := make(map[string]int)
	for _, cls := range jf.descendantsOfType(jf.tree.Root(), "class_declaration", "interface_declaration", "record_declaration") {
		if !jf.hasModifier(cls, "public") {
			continue
		}
		isIface := jf.nodeType(cls) == "interface_declaration"
		cn := jf.childByField(cls, "name")
		if cn == nil {
			continue
		}
		clsName := jf.text(cn)
		for _, m := range jf.descendantsOfType(cls, "method_declaration", "constructor_declaration") {
			if jf.ancestorOfType(m, "class_declaration", "interface_declaration", "record_declaration") != cls {
				continue
			}
			if !isIface && !jf.hasModifier(m, "public") && !jf.hasModifier(m, "protected") {
				continue
			}
			mn := jf.childByField(m, "name")
			if mn == nil {
				continue
			}
			ret := ""
			if rt := jf.childByField(m, "type"); rt != nil {
				ret = simpleType(jf.text(rt)) + " "
			}
			var paramTypes []string
			if ps := jf.childByField(m, "parameters"); ps != nil {
				for _, fp := range jf.descendantsOfType(ps, "formal_parameter", "spread_parameter") {
					if tn := jf.childByField(fp, "type"); tn != nil {
						paramTypes = append(paramTypes, simpleType(jf.text(tn)))
					}
				}
			}
			sig := fmt.Sprintf("%s.%s%s(%s)", clsName, ret, jf.text(mn), strings.Join(paramTypes, ", "))
			sl, _ := jf.linesOf(m)
			sigs[sig] = sl
		}
	}
	return sigs
}

// --- AOG-API-002 & AOG-API-003: Spring HTTP contract ---

type httpEndpoint struct {
	methods        []string // empty means unrestricted @RequestMapping
	path           string
	consumes       []string
	produces       []string
	requiredParams map[string]string // "param:foo" or "header:X-Foo" or "body" -> label
	dtoTypes       []string
	line           int
}

func (e httpEndpoint) key() string {
	ms := append([]string{}, e.methods...)
	sort.Strings(ms)
	return strings.Join(ms, "|") + " " + e.path
}

func extractControllerEndpoints(jf *javaFile) []httpEndpoint {
	var out []httpEndpoint
	for _, cls := range jf.descendantsOfType(jf.tree.Root(), "class_declaration") {
		if !jf.hasAnnotation(cls, "RestController", "Controller") {
			continue
		}
		classPath := ""
		if rm := jf.findAnnotation(cls, "RequestMapping"); rm != nil {
			classPath = extractMappingPath(rm.text)
		}
		for _, m := range jf.descendantsOfType(cls, "method_declaration") {
			if jf.ancestorOfType(m, "class_declaration") != cls {
				continue
			}
			ep, ok := parseHandlerEndpoint(jf, m, classPath)
			if ok {
				out = append(out, ep)
			}
		}
	}
	return out
}

func parseHandlerEndpoint(jf *javaFile, m *gotreesitter.Node, classPath string) (httpEndpoint, bool) {
	var methods []string
	var subPath string
	var consumes, produces []string
	found := false

	for _, a := range jf.annotationsOf(m) {
		switch a.name {
		case "GetMapping":
			found, methods, subPath = true, []string{"GET"}, extractMappingPath(a.text)
		case "PostMapping":
			found, methods, subPath = true, []string{"POST"}, extractMappingPath(a.text)
		case "PutMapping":
			found, methods, subPath = true, []string{"PUT"}, extractMappingPath(a.text)
		case "DeleteMapping":
			found, methods, subPath = true, []string{"DELETE"}, extractMappingPath(a.text)
		case "PatchMapping":
			found, methods, subPath = true, []string{"PATCH"}, extractMappingPath(a.text)
		case "RequestMapping":
			found = true
			subPath = extractMappingPath(a.text)
			methods = extractRequestMethods(a.text)
		default:
			continue
		}
		consumes = extractAnnotationStringList(a.text, "consumes")
		produces = extractAnnotationStringList(a.text, "produces")
		break
	}
	if !found {
		return httpEndpoint{}, false
	}

	reqParams := make(map[string]string)
	var dtoTypes []string
	if rt := jf.childByField(m, "type"); rt != nil {
		dtoTypes = append(dtoTypes, extractCandidateDTOTypes(jf.text(rt))...)
	}
	if ps := jf.childByField(m, "parameters"); ps != nil {
		for _, fp := range jf.descendantsOfType(ps, "formal_parameter") {
			tn := jf.childByField(fp, "type")
			nn := jf.childByField(fp, "name")
			tName := ""
			if tn != nil {
				tName = simpleType(jf.text(tn))
			}
			pName := ""
			if nn != nil {
				pName = jf.text(nn)
			}
			for _, a := range jf.annotationsOf(fp) {
				switch a.name {
				case "RequestParam", "RequestHeader":
					if isParamRequired(a.text, tName) {
						wireName := extractMappingPath(a.text)
						if wireName == "" {
							wireName = extractAnnotationStringAttr(a.text, "name")
						}
						if wireName == "" {
							wireName = pName
						}
						reqParams[a.name+":"+wireName] = fmt.Sprintf("@%s %s", a.name, wireName)
					}
				case "RequestBody":
					if tn != nil {
						dtoTypes = append(dtoTypes, extractCandidateDTOTypes(jf.text(tn))...)
					}
					if isParamRequired(a.text, tName) {
						reqParams["RequestBody"] = "@RequestBody"
					}
				}
			}
		}
	}

	sl, _ := jf.linesOf(m)
	return httpEndpoint{
		methods:        methods,
		path:           joinURLPaths(classPath, subPath),
		consumes:       consumes,
		produces:       produces,
		requiredParams: reqParams,
		dtoTypes:       dtoTypes,
		line:           sl,
	}, true
}

func isParamRequired(annText, typeName string) bool {
	if typeName == "Optional" {
		return false
	}
	if regexp.MustCompile(`required\s*=\s*false`).MatchString(annText) {
		return false
	}
	if strings.Contains(annText, "defaultValue") {
		return false
	}
	return true
}

var (
	reFirstQuoted    = regexp.MustCompile(`"([^"]*)"`)
	reRequestMethod  = regexp.MustCompile(`RequestMethod\.(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)`)
	reNamedAttrBlock = regexp.MustCompile(`(\w+)\s*=\s*(?:\{([^}]*)\}|"([^"]*)")`)
)

func extractMappingPath(annText string) string {
	if p := extractAnnotationStringAttr(annText, "path"); p != "" {
		return p
	}
	if v := extractAnnotationStringAttr(annText, "value"); v != "" {
		return v
	}
	// Positional @GetMapping("/users")
	if idx := strings.IndexByte(annText, '('); idx >= 0 {
		inside := annText[idx+1:]
		if !strings.Contains(inside, "=") {
			if m := reFirstQuoted.FindStringSubmatch(inside); m != nil {
				return m[1]
			}
		}
	}
	return ""
}

func extractRequestMethods(annText string) []string {
	var ms []string
	for _, m := range reRequestMethod.FindAllStringSubmatch(annText, -1) {
		ms = append(ms, m[1])
	}
	return ms
}

func extractAnnotationStringList(annText, attr string) []string {
	for _, m := range reNamedAttrBlock.FindAllStringSubmatch(annText, -1) {
		if m[1] != attr {
			continue
		}
		if m[3] != "" {
			return []string{m[3]}
		}
		var out []string
		for _, q := range reFirstQuoted.FindAllStringSubmatch(m[2], -1) {
			out = append(out, q[1])
		}
		return out
	}
	return nil
}

func joinURLPaths(a, b string) string {
	a = strings.Trim(strings.TrimSpace(a), "/")
	b = strings.Trim(strings.TrimSpace(b), "/")
	switch {
	case a == "" && b == "":
		return "/"
	case a == "":
		return "/" + b
	case b == "":
		return "/" + a
	default:
		return "/" + a + "/" + b
	}
}

func extractCandidateDTOTypes(raw string) []string {
	skip := map[string]bool{
		"ResponseEntity": true, "List": true, "Set": true, "Map": true, "Page": true, "Slice": true,
		"Optional": true, "Mono": true, "Flux": true, "String": true, "Integer": true, "Long": true,
		"Boolean": true, "Double": true, "Void": true, "Object": true, "BigDecimal": true, "UUID": true,
	}
	re := regexp.MustCompile(`\b[A-Z][A-Za-z0-9_]*\b`)
	var out []string
	for _, tok := range re.FindAllString(raw, -1) {
		if !skip[tok] {
			out = append(out, tok)
		}
	}
	return out
}

func checkAPI002And003HTTPContract(bf, cf *javaFile, allCurEndpoints map[string]bool) []model.Finding {
	baseEps := extractControllerEndpoints(bf)
	curEps := extractControllerEndpoints(cf)
	if len(baseEps) == 0 {
		return nil
	}

	curByKey := make(map[string]httpEndpoint, len(curEps))
	curByPath := make(map[string][]httpEndpoint)
	for _, ep := range curEps {
		curByKey[ep.key()] = ep
		curByPath[ep.path] = append(curByPath[ep.path], ep)
	}

	var out []model.Finding
	for _, bep := range baseEps {
		cep, exactMatch := curByKey[bep.key()]
		if !exactMatch {
			// Check if unrestricted @RequestMapping(path) was restricted to specific methods on the same path.
			if len(bep.methods) == 0 && len(curByPath[bep.path]) > 0 {
				out = append(out, cf.makeFindingAt("AOG-API-002", "HTTP endpoint removed or changed",
					model.CategoryAPICompatibility, model.SeverityMajor, curByPath[bep.path][0].line, 1, curByPath[bep.path][0].line,
					fmt.Sprintf("Unrestricted @RequestMapping(%q) was restricted to specific HTTP methods.", bep.path),
					"Keep supporting all previously accepted HTTP methods or coordinate the breaking change with clients."))
				continue
			}
			// If moved to another changed controller in the same turn, don't report.
			if allCurEndpoints[bep.key()] {
				continue
			}
			out = append(out, cf.makeFindingAt("AOG-API-002", "HTTP endpoint removed or changed",
				model.CategoryAPICompatibility, model.SeverityMajor, bep.line, 1, bep.line,
				fmt.Sprintf("HTTP endpoint '%s' was removed or its path/method changed.", strings.TrimSpace(bep.key())),
				"Keep the previous mapping (delegating to the new handler) until all clients migrate."))
			continue
		}

		// Check dropped consumes/produces media types (AOG-API-002).
		for _, c := range bep.consumes {
			if !containsString(cep.consumes, c) && len(cep.consumes) > 0 {
				out = append(out, cf.makeFindingAt("AOG-API-002", "HTTP endpoint removed or changed",
					model.CategoryAPICompatibility, model.SeverityMajor, cep.line, 1, cep.line,
					fmt.Sprintf("Endpoint '%s' dropped consumes media type %q.", strings.TrimSpace(cep.key()), c),
					"Keep accepting the previous media type alongside the new one."))
			}
		}
		for _, pr := range bep.produces {
			if !containsString(cep.produces, pr) && len(cep.produces) > 0 {
				out = append(out, cf.makeFindingAt("AOG-API-002", "HTTP endpoint removed or changed",
					model.CategoryAPICompatibility, model.SeverityMajor, cep.line, 1, cep.line,
					fmt.Sprintf("Endpoint '%s' dropped produces media type %q.", strings.TrimSpace(cep.key()), pr),
					"Keep producing the previous media type alongside the new one."))
			}
		}

		// AOG-API-003: New required parameter added to existing endpoint.
		for k, label := range cep.requiredParams {
			if _, existed := bep.requiredParams[k]; !existed {
				out = append(out, cf.makeFindingAt("AOG-API-003", "Endpoint requires a new parameter",
					model.CategoryAPICompatibility, model.SeverityMajor, cep.line, 1, cep.line,
					fmt.Sprintf("Endpoint '%s' now requires new parameter %s.", strings.TrimSpace(cep.key()), label),
					"Make the new parameter optional (required = false, defaultValue, or Optional<T>) so existing clients keep working."))
			}
		}
	}
	return out
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

// --- AOG-API-004: JSON field renamed or removed on DTOs ---

func checkAPI004JSONFields(bf, cf *javaFile, controllerDTOs map[string]bool) []model.Finding {
	baseDTOs := extractJSONTypes(bf)
	curDTOs := extractJSONTypes(cf)

	var out []model.Finding
	for typeName, baseFields := range baseDTOs {
		curFields, exists := curDTOs[typeName]
		if !exists {
			continue
		}
		// Only inspect DTOs referenced by a controller OR annotated with Jackson/Lombok/DTO naming.
		if !controllerDTOs[typeName] && !looksLikeDTOType(typeName, bf) {
			continue
		}
		for jsonName, line := range baseFields {
			if _, ok := curFields[jsonName]; !ok {
				out = append(out, cf.makeFindingAt("AOG-API-004", "JSON field renamed or removed",
					model.CategoryAPICompatibility, model.SeverityMajor, line, 1, line,
					fmt.Sprintf("JSON property '%s' on type '%s' was removed or renamed.", jsonName, typeName),
					fmt.Sprintf("Keep the JSON wire name with @JsonProperty(%q) or retain the property.", jsonName)))
			}
		}
	}
	return out
}

func looksLikeDTOType(name string, jf *javaFile) bool {
	low := strings.ToLower(name)
	return strings.HasSuffix(low, "dto") || strings.HasSuffix(low, "request") || strings.HasSuffix(low, "response") ||
		strings.HasSuffix(low, "payload") || strings.Contains(jf.src, "JsonProperty")
}

func extractJSONTypes(jf *javaFile) map[string]map[string]int {
	res := make(map[string]map[string]int)
	for _, cls := range jf.descendantsOfType(jf.tree.Root(), "class_declaration", "record_declaration") {
		cn := jf.childByField(cls, "name")
		if cn == nil {
			continue
		}
		clsName := jf.text(cn)
		ignored := make(map[string]bool)
		if jip := jf.findAnnotation(cls, "JsonIgnoreProperties"); jip != nil {
			for _, q := range reFirstQuoted.FindAllStringSubmatch(jip.text, -1) {
				ignored[q[1]] = true
			}
		}
		hasLombok := jf.hasAnnotation(cls, "Data", "Value", "Getter")
		props := make(map[string]int)

		// 1. Record components
		if jf.nodeType(cls) == "record_declaration" {
			if ps := jf.childByField(cls, "parameters"); ps != nil {
				for _, fp := range jf.descendantsOfType(ps, "formal_parameter") {
					if jf.hasAnnotation(fp, "JsonIgnore") {
						continue
					}
					nn := jf.childByField(fp, "name")
					if nn == nil {
						continue
					}
					wire := jf.text(nn)
					if jp := jf.findAnnotation(fp, "JsonProperty"); jp != nil {
						if custom := extractMappingPath(jp.text); custom != "" {
							wire = custom
						}
					}
					if !ignored[wire] {
						sl, _ := jf.linesOf(fp)
						props[wire] = sl
					}
				}
			}
		}

		// 2. Fields (public fields, Lombok fields, or @JsonProperty-annotated fields)
		for _, f := range jf.descendantsOfType(cls, "field_declaration") {
			if jf.ancestorOfType(f, "class_declaration", "record_declaration") != cls || jf.hasModifier(f, "static") {
				continue
			}
			if jf.hasAnnotation(f, "JsonIgnore") {
				continue
			}
			jp := jf.findAnnotation(f, "JsonProperty")
			if !jf.hasModifier(f, "public") && !hasLombok && jp == nil {
				continue
			}
			for _, d := range jf.childrenOfType(f, "variable_declarator") {
				nn := jf.childByField(d, "name")
				if nn == nil {
					continue
				}
				wire := jf.text(nn)
				if jp != nil {
					if custom := extractMappingPath(jp.text); custom != "" {
						wire = custom
					}
				}
				if !ignored[wire] {
					sl, _ := jf.linesOf(f)
					props[wire] = sl
				}
			}
		}

		// 3. Public getter methods (`getFoo()` / `isFoo()`)
		for _, m := range jf.descendantsOfType(cls, "method_declaration") {
			if jf.ancestorOfType(m, "class_declaration", "record_declaration") != cls {
				continue
			}
			if !jf.hasModifier(m, "public") || jf.hasModifier(m, "static") || jf.hasAnnotation(m, "JsonIgnore") {
				continue
			}
			ps := jf.childByField(m, "parameters")
			if ps != nil && len(jf.childrenOfType(ps, "formal_parameter")) > 0 {
				continue
			}
			mn := jf.childByField(m, "name")
			if mn == nil {
				continue
			}
			mName := jf.text(mn)
			wire := ""
			if strings.HasPrefix(mName, "get") && len(mName) > 3 && mName != "getClass" {
				wire = lowerFirstRune(mName[3:])
			} else if strings.HasPrefix(mName, "is") && len(mName) > 2 {
				wire = lowerFirstRune(mName[2:])
			}
			if wire == "" {
				continue
			}
			if jp := jf.findAnnotation(m, "JsonProperty"); jp != nil {
				if custom := extractMappingPath(jp.text); custom != "" {
					wire = custom
				}
			}
			if !ignored[wire] {
				sl, _ := jf.linesOf(m)
				props[wire] = sl
			}
		}

		if len(props) > 0 {
			res[clsName] = props
		}
	}
	return res
}

// --- AOG-CFG-002: Spring @Value / @ConfigurationProperties key never defined ---

var reValuePlaceholder = regexp.MustCompile(`\$\{([^}:]+)\}`)

func checkCFG002UndefinedConfigKeys(bf, cf *javaFile, defined map[string]bool) []model.Finding {
	baseKeys := make(map[string]bool)
	if bf != nil {
		for k := range extractRequiredConfigKeys(bf) {
			baseKeys[k] = true
		}
	}
	curKeys := extractRequiredConfigKeys(cf)

	var out []model.Finding
	for key, line := range curKeys {
		if baseKeys[key] {
			continue // pre-existing key, not introduced in this turn
		}
		if !isSpringKeyDefined(key, defined) {
			out = append(out, cf.makeFindingAt("AOG-CFG-002", "Configuration key never defined",
				model.CategoryConfig, model.SeverityMajor, line, 1, line,
				fmt.Sprintf("Spring configuration key '%s' is required with no default and is not defined in any application*.yml/properties file.", key),
				fmt.Sprintf("Define '%s' in application.yml/properties or supply a default value like ${%s:...}.", key, key)))
		}
	}
	return out
}

func extractRequiredConfigKeys(jf *javaFile) map[string]int {
	keys := make(map[string]int)
	// 1. @Value("${some.key}") without a `:default`
	for _, ann := range jf.descendantsOfType(jf.tree.Root(), "annotation") {
		nn := jf.childByField(ann, "name")
		if nn == nil || simpleType(jf.text(nn)) != "Value" {
			continue
		}
		txt := jf.text(ann)
		for _, m := range reValuePlaceholder.FindAllStringSubmatch(txt, -1) {
			rawKey := strings.TrimSpace(m[1])
			// Ensure the full ${...} match did not have a ':' default (reValuePlaceholder stops at ':' or '}').
			if strings.Contains(txt, "${"+rawKey+":") {
				continue
			}
			sl, _ := jf.linesOf(ann)
			keys[rawKey] = sl
		}
	}
	// 2. @Validated @ConfigurationProperties(prefix = "app.foo") mandatory fields (@NotNull/@NotBlank/@NotEmpty)
	for _, cls := range jf.descendantsOfType(jf.tree.Root(), "class_declaration", "record_declaration") {
		cpAnn := jf.findAnnotation(cls, "ConfigurationProperties")
		if cpAnn == nil || !jf.hasAnnotation(cls, "Validated") {
			continue
		}
		prefix := extractAnnotationStringAttr(cpAnn.text, "prefix")
		if prefix == "" {
			prefix = extractMappingPath(cpAnn.text)
		}
		if prefix == "" {
			continue
		}
		for _, f := range jf.descendantsOfType(cls, "field_declaration") {
			if jf.ancestorOfType(f, "class_declaration", "record_declaration") != cls {
				continue
			}
			if !jf.hasAnnotation(f, "NotNull", "NotBlank", "NotEmpty") {
				continue
			}
			for _, d := range jf.childrenOfType(f, "variable_declarator") {
				if nn := jf.childByField(d, "name"); nn != nil {
					if jf.childByField(d, "value") != nil {
						continue // has field default initializer
					}
					sl, _ := jf.linesOf(f)
					keys[prefix+"."+jf.text(nn)] = sl
				}
			}
		}
	}
	return keys
}

func normalizeRelaxedKey(k string) string {
	// Spring Boot relaxed binding: app.my-key == app.myKey == APP_MY_KEY -> "app.mykey"
	s := strings.ToLower(strings.TrimSpace(k))
	s = strings.ReplaceAll(s, "-", "")
	s = strings.ReplaceAll(s, "_", "")
	return s
}

func isSpringKeyDefined(key string, defined map[string]bool) bool {
	if defined[normalizeRelaxedKey(key)] {
		return true
	}
	return false
}

func collectSpringConfigKeys(projectRoot string) (map[string]bool, bool) {
	keys := make(map[string]bool)
	foundFile := false
	if projectRoot == "" {
		return keys, false
	}
	_ = filepath.WalkDir(projectRoot, func(path string, de os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if de.IsDir() {
			n := de.Name()
			if n == ".git" || n == "target" || n == "build" || n == "node_modules" || n == ".agentomniguard" {
				return filepath.SkipDir
			}
			return nil
		}
		low := strings.ToLower(de.Name())
		if !(strings.HasPrefix(low, "application") || strings.HasPrefix(low, "bootstrap")) {
			return nil
		}
		if strings.HasSuffix(low, ".properties") {
			foundFile = true
			if data, err := os.ReadFile(path); err == nil {
				parsePropertiesKeys(string(data), keys)
			}
		} else if strings.HasSuffix(low, ".yml") || strings.HasSuffix(low, ".yaml") {
			foundFile = true
			if data, err := os.ReadFile(path); err == nil {
				parseYAMLKeys(data, keys)
			}
		}
		return nil
	})
	return keys, foundFile
}

func parsePropertiesKeys(content string, out map[string]bool) {
	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") {
			continue
		}
		sep := strings.IndexAny(line, "=:")
		if sep <= 0 {
			continue
		}
		out[normalizeRelaxedKey(line[:sep])] = true
	}
}

func parseYAMLKeys(data []byte, out map[string]bool) {
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	for {
		var doc any
		if err := dec.Decode(&doc); err != nil {
			break
		}
		flattenYAMLKeys("", doc, out)
	}
}

func flattenYAMLKeys(prefix string, node any, out map[string]bool) {
	m, ok := node.(map[string]any)
	if !ok {
		if prefix != "" {
			out[normalizeRelaxedKey(prefix)] = true
		}
		return
	}
	for k, v := range m {
		next := k
		if prefix != "" {
			next = prefix + "." + k
		}
		out[normalizeRelaxedKey(next)] = true
		flattenYAMLKeys(next, v, out)
	}
}
