package config

import _ "embed"

//go:embed defaults.yml
var DefaultsYAML []byte

const (
	// ProjectFileName is the committable project-level config file.
	ProjectFileName = "agentomniguard.yml"
	// UserConfigDir is the user-level config directory under $HOME.
	UserConfigDir = ".agentomniguard"
	// UserFileName is the user-level config file inside ~/.agentomniguard/.
	UserFileName = "config.yml"
	// EnvPrefix is the prefix for environment-variable overrides.
	EnvPrefix = "AGENTOMNIGUARD_"
)

// Config holds the fully resolved AgentOmniGuard configuration.
type Config struct {
	Exclude      []string                `yaml:"exclude"`
	Languages    LanguagesConfig         `yaml:"languages"`
	Build        BuildConfig             `yaml:"build"`
	FastGate     FastGateConfig          `yaml:"fastGate"`
	FullGate     FullGateConfig          `yaml:"fullGate"`
	Tests        TestsConfig             `yaml:"tests"`
	Linters      LintersConfig           `yaml:"linters"`
	Rules        map[string]RuleOverride `yaml:"rules"`
	Suppressions SuppressionsConfig      `yaml:"suppressions"`
	Deps         DepsConfig              `yaml:"deps"`
	API          APIConfig               `yaml:"api"`
	Arch         ArchConfig              `yaml:"arch"`
	Report       ReportConfig            `yaml:"report"`
	Loop         LoopConfig              `yaml:"loop"`
	Handoff      HandoffConfig           `yaml:"handoff"`
	Consult      ConsultConfig           `yaml:"consult"`
	Notify       NotifyConfig            `yaml:"notify"`
	State        StateConfig             `yaml:"state"`
}

type LanguagesConfig struct {
	Enabled []string `yaml:"enabled"`
}

type BuildConfig struct {
	Maven  MavenBuildConfig `yaml:"maven"`
	Gradle ToolArgsConfig   `yaml:"gradle"`
	Dotnet ToolArgsConfig   `yaml:"dotnet"`
	Go     ToolArgsConfig   `yaml:"go"`
	Cargo  ToolArgsConfig   `yaml:"cargo"`
	Python ToolArgsConfig   `yaml:"python"`
	Node   ToolArgsConfig   `yaml:"node"`
}

type MavenBuildConfig struct {
	UseDaemon    bool     `yaml:"useDaemon"`
	OfflineFirst bool     `yaml:"offlineFirst"`
	ExtraArgs    []string `yaml:"extraArgs"`
}

type ToolArgsConfig struct {
	ExtraArgs []string `yaml:"extraArgs"`
}

type FastGateConfig struct {
	Enabled       bool   `yaml:"enabled"`
	BudgetMillis  int    `yaml:"budgetMillis"`
	CompileErrors string `yaml:"compileErrors"` // advise | block
}

type FullGateConfig struct {
	Enabled              bool `yaml:"enabled"`
	BudgetSeconds        int  `yaml:"budgetSeconds"`
	MaxConsecutiveBlocks int  `yaml:"maxConsecutiveBlocks"`
}

type TestsConfig struct {
	Scope              string `yaml:"scope"` // affected | module | all | none
	MaxClasses         int    `yaml:"maxClasses"`
	IncludeIntegration bool   `yaml:"includeIntegration"`
	UnrelatedFailures  string `yaml:"unrelatedFailures"` // advise | block
}

type LintersConfig struct {
	External bool `yaml:"external"`
}

type RuleOverride struct {
	Enabled  *bool          `yaml:"enabled,omitempty"`
	Severity string         `yaml:"severity,omitempty"`
	Exclude  []string       `yaml:"exclude,omitempty"`
	Options  map[string]any `yaml:",inline"`
}

type SuppressionsConfig struct {
	AllowAgentAdded bool `yaml:"allowAgentAdded"`
}

type DepsConfig struct {
	OSV OSVConfig `yaml:"osv"`
}

type OSVConfig struct {
	Enabled        bool `yaml:"enabled"`
	TimeoutSeconds int  `yaml:"timeoutSeconds"`
}

type APIConfig struct {
	PublicPackages []string `yaml:"publicPackages"`
}

type ArchConfig struct {
	Rules []ArchRule `yaml:"rules"`
}

type ArchRule struct {
	From            string   `yaml:"from"`
	MustNotDependOn []string `yaml:"mustNotDependOn"`
}

type ReportConfig struct {
	MaxFindings      int  `yaml:"maxFindings"`
	MaxChars         int  `yaml:"maxChars"`
	ASCII            bool `yaml:"ascii"`
	AdviseOnPostEdit bool `yaml:"adviseOnPostEdit"`
	SARIF            bool `yaml:"sarif"`
}

type LoopConfig struct {
	RepeatThreshold   int `yaml:"repeatThreshold"`
	OscillationWindow int `yaml:"oscillationWindow"`
	NoProgressWindow  int `yaml:"noProgressWindow"`
	MaxBlockedRuns    int `yaml:"maxBlockedRuns"`
	MaxSnapshots      int `yaml:"maxSnapshots"`
}

type HandoffConfig struct {
	CopyToProjectRoot  bool     `yaml:"copyToProjectRoot"`
	MaxFileLines       int      `yaml:"maxFileLines"`
	MaxDiffLines       int      `yaml:"maxDiffLines"`
	TranscriptMessages int      `yaml:"transcriptMessages"`
	RedactPatterns     []string `yaml:"redactPatterns"`
}

type ConsultConfig struct {
	Enabled        bool              `yaml:"enabled"`
	Order          []string          `yaml:"order"`
	TimeoutSeconds int               `yaml:"timeoutSeconds"`
	Claude         ConsultClaude     `yaml:"claude"`
	Commands       map[string]string `yaml:"commands"`
}

type ConsultClaude struct {
	Model string `yaml:"model"`
}

type NotifyConfig struct {
	TerminalBell bool       `yaml:"terminalBell"`
	Sound        bool       `yaml:"sound"`
	Toast        bool       `yaml:"toast"`
	Consultation bool       `yaml:"consultation"`
	Ntfy         NtfyConfig `yaml:"ntfy"`
}

type NtfyConfig struct {
	Enabled bool   `yaml:"enabled"`
	URL     string `yaml:"url"`
}

type StateConfig struct {
	RetentionDays int `yaml:"retentionDays"`
}
