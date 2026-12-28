package registry

import (
	"fmt"

	"github.com/dev-codeforge-labs/agentomniguard/internal/adapter"
	"github.com/dev-codeforge-labs/agentomniguard/internal/adapter/antigravity"
	"github.com/dev-codeforge-labs/agentomniguard/internal/adapter/claude"
	"github.com/dev-codeforge-labs/agentomniguard/internal/adapter/codex"
	"github.com/dev-codeforge-labs/agentomniguard/internal/adapter/gemini"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
)

var (
	claudeAdapter      = claude.New()
	geminiAdapter      = gemini.New()
	codexAdapter       = codex.New()
	antigravityAdapter = antigravity.New()
)

// ForKind returns the AgentAdapter for the given AgentKind.
func ForKind(kind model.AgentKind) (adapter.Adapter, error) {
	switch kind {
	case model.AgentClaude:
		return claudeAdapter, nil
	case model.AgentGemini:
		return geminiAdapter, nil
	case model.AgentCodex:
		return codexAdapter, nil
	case model.AgentAntigravity:
		return antigravityAdapter, nil
	default:
		return nil, fmt.Errorf("no hook adapter for agent %q", kind)
	}
}
