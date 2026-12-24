package cfgcheck

import (
	"testing"

	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
)

func TestCheckConfigSecretsAcrossFormatsAndProfiles(t *testing.T) {
	// Spring production YAML: BLOCKER for real password, ignores token-uri & ${ENV} & placeholder
	yml := `
spring:
  datasource:
    password: s3cr3tProdPassword!
    url: jdbc:postgresql://db.example.com/app
security:
  oauth2:
    token-uri: https://auth.example.com/token
    client-secret: ${OAUTH_SECRET}
`
	findings := CheckConfigSecrets("src/main/resources/application.yml", yml)
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding in prod application.yml, got %+v", findings)
	}
	if findings[0].RuleID != RuleConfigSecret || findings[0].Severity != model.SeverityBlocker {
		t.Errorf("expected BLOCKER AOG-CFG-001, got %+v", findings[0])
	}

	// Dev profile downgrades to MAJOR
	devFindings := CheckConfigSecrets("src/main/resources/application-dev.yml", yml)
	if len(devFindings) != 1 || devFindings[0].Severity != model.SeverityMajor {
		t.Errorf("expected MAJOR in dev profile, got %+v", devFindings)
	}

	// .NET appsettings.json
	dotnetJSON := `{"ConnectionStrings":{"Default":"postgres://app:mySecretPass99@prod-db:5432/orders"},"ApiKey":"live_secret_value_12345"}`
	csFindings := CheckConfigSecrets("services/api/appsettings.json", dotnetJSON)
	if len(csFindings) != 2 {
		t.Fatalf("expected 2 findings in appsettings.json, got %+v", csFindings)
	}

	// .env file
	envContent := "STRIPE_API_KEY=sk_live_abcdefgh123456\nPUBLIC_URL=https://example.org\n"
	envFindings := CheckConfigSecrets(".env", envContent)
	if len(envFindings) != 1 {
		t.Fatalf("expected 1 finding in .env, got %+v", envFindings)
	}
}

func TestCheckHardcodedHosts(t *testing.T) {
	src := "package app\nconst endpoint = \"http://localhost:8080/api\"\nconst h2 = \"jdbc:h2:mem:test\"\n"
	findings := CheckHardcodedHosts("internal/client.go", src, false)
	if len(findings) != 1 || findings[0].RuleID != RuleHardcodedHost || findings[0].Line != 2 {
		t.Fatalf("expected 1 AOG-CFG-003 on line 2, got %+v", findings)
	}
	// Test files are exempt
	if got := CheckHardcodedHosts("internal/client_test.go", src, true); len(got) != 0 {
		t.Errorf("test files should not trigger AOG-CFG-003, got %+v", got)
	}
}
