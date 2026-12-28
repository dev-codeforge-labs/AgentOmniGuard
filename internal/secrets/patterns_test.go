package secrets

import (
	"regexp"
	"strings"
	"testing"
)

func TestFindKnownFormatsAndRedact(t *testing.T) {
	sample := "aws=AKIAIOSFODNN7EXAMPLE gh=ghp_123456789012345678901234567890123456 db=postgres://admin:supersecret@db.internal:5432/app"
	matches := FindKnownFormats(sample)
	if len(matches) != 3 {
		t.Fatalf("expected 3 matches, got %d: %+v", len(matches), matches)
	}
	redacted := Redact(sample, []*regexp.Regexp{regexp.MustCompile(`CUSTOM_[0-9]+`)})
	if strings.Contains(redacted, "AKIAIOSFODNN7EXAMPLE") || strings.Contains(redacted, "ghp_") || strings.Contains(redacted, "supersecret") {
		t.Errorf("secrets leaked after Redact: %s", redacted)
	}
}

func TestIsSecretShapedAndPlaceholders(t *testing.T) {
	if !isSecretShaped("apiKey", "live_9876543210abcdef") {
		t.Error("expected real apiKey literal to be flagged")
	}
	for _, placeholder := range []string{"", "changeme", "${DB_PASSWORD}", "<secret>", "********", "short"} {
		if isSecretShaped("dbPassword", placeholder) {
			t.Errorf("placeholder/short %q should not be flagged", placeholder)
		}
	}
	if isSecretShaped("username", "administrator_long_name") {
		t.Error("non-secret identifier name should not be flagged")
	}
}

func TestIsHardcodedSecretIgnoresNamesAboutSecrets(t *testing.T) {
	for name, value := range map[string]string{
		"TOKEN_HEADER":     "X-Auth-Token",
		"passwordField":    "passwordConfirmation",
		"PASSWORD_PARAM":   "password_confirmation",
		"TOKEN_URL":        "/oauth2/token/refresh",
		"tokenEndpoint":    "https://id.example.com/token",
		"TOKEN_KEY":        "app.auth.token",
		"ACCESS_TOKEN":     "access_token",
		"refreshToken":     "refreshToken",
		"passwordLabel":    "Introduce tu password",
		"ErrWrongPassword": "the password is not valid",
	} {
		if InCode(name, value) != "" {
			t.Errorf("%s = %q is not a secret", name, value)
		}
	}
	for name, value := range map[string]string{
		"apiKey":        "live_9876543210abcdef",
		"dbPassword":    "Sup3rS3cretPw99",
		"DB_PASSWORD":   "correcthorsebattery",
		"token":         "Bearer abcdef1234567890",
		"clientSecret":  "kX9-qq.Zt_77",
		"user.password": "hunter2hunter2",
	} {
		if InCode(name, value) == "" {
			t.Errorf("%s = %q must still be reported", name, value)
		}
	}
}

func TestRedactFileMasksConfigurationByKey(t *testing.T) {
	cases := []struct {
		file, content string
		hidden, kept  []string
	}{
		{".env", "# local\nDB_PASSWORD=Sup3rS3cretPw99\nexport STRIPE=sk_abc\nSMTP_PASS='p w'\nPORT=8080\nDEBUG=true\n",
			[]string{"Sup3rS3cretPw99", "sk_abc", "p w"}, []string{"# local", "DB_PASSWORD=", "PORT=8080", "DEBUG=true"}},
		{"application.yml", "spring:\n  datasource:\n    url: jdbc:postgresql://db/app\n    password: hunter\n  jwt:\n    token-validity-seconds: 3600\n    signing-key: |\n      lineone\n      linetwo\n    other: ok\n  api-tokens:\n  - firsttok\n  - secondtok\n  name: demo\n  ref: ${DB_PASSWORD}\n  secret: ${S:fallbackpw}\n",
			[]string{"hunter", "lineone", "linetwo", "firsttok", "secondtok", "fallbackpw"},
			[]string{"jdbc:postgresql://db/app", "token-validity-seconds: 3600", "other: ok", "name: demo", "${DB_PASSWORD}"}},
		{"appsettings.json", "{\n  \"ConnectionStrings\": { \"Default\": \"Server=db;User=sa;Password=letmein;Timeout=5\" },\n  \"ApiKey\": \"abc\",\n  \"Title\": \"Shop\"\n}\n",
			[]string{"letmein", `"abc"`}, []string{"Server=db", `"Title": "Shop"`}},
		{"db.properties", "db.user=app\ndb.password=x y z\n", []string{"x y z"}, []string{"db.user=app"}},
	}
	for _, c := range cases {
		got := RedactFile(c.file, c.content)
		for _, h := range c.hidden {
			if strings.Contains(got, h) {
				t.Errorf("%s: %q leaked:\n%s", c.file, h, got)
			}
		}
		for _, k := range c.kept {
			if !strings.Contains(got, k) {
				t.Errorf("%s: %q should have been kept:\n%s", c.file, k, got)
			}
		}
	}
}

func TestRedactMasksAssignedSecretsButKeepsCode(t *testing.T) {
	leaks := []string{
		`String password = "hunter";`,
		`const PASSWORD: &str = "hunter";`,
		`const password: string = 'hunter'`,
		`{"password": "hunter"}`,
		`props.put("db.password", "hunter");`,
		`<property name="password" value="hunter"/>`,
		`<password>hunter</password>`,
		`ran with DB_PASSWORD=hunter and it failed`,
		`mysql --password hunter`,
		`Server=db;Password=hunter;Timeout=5`,
		`password: hunter2hunter`,
		`Authorization: Bearer hunter1234567890`,
		"-----BEGIN RSA PRIVATE KEY-----\nMIIhunterAAAA\nBBBB\n-----END RSA PRIVATE KEY-----",
		`k = "-----BEGIN PRIVATE KEY-----\nMIIhunter\n-----END PRIVATE KEY-----"`,
	}
	for _, text := range leaks {
		if got := Redact(text, nil); strings.Contains(got, "hunter") {
			t.Errorf("leaked: %s", got)
		}
	}
	for _, code := range []string{
		"func login(user string, password string) error {",
		"interface Login { password: string; token: Token }",
		"this.password = password;",
		"token := strings.TrimSpace(r.Header.Get(name))",
		`tokenHeader = "X-Auth-Token"`,
		`password: ${DB_PASSWORD}`,
		`String password = "${db.password}";`,
	} {
		if got := Redact(code, nil); got != code {
			t.Errorf("code was altered:\n  %s\n  %s", code, got)
		}
	}
}

func TestCodeAndConfigurationShareTheSameJudge(t *testing.T) {
	for name, value := range map[string]string{
		"token":        "string.quoted.double",
		"tokenData":    "comment line",
		"tokenizer":    "cl100k_base",
		"maxTokens":    "limit4096tokens",
		"db_url":       "postgres://{user}:{password}@{host}/app",
		"jdbcUrl":      "jdbc:mysql://db/app?user=a&password=${DB_PASSWORD}",
		"passwordTmpl": "prefix-${DB_PASSWORD}-suffix",
	} {
		if got := InCode(name, value); got != "" {
			t.Errorf("code: %s = %q is not a secret: %s", name, value, got)
		}
		if got := InConfig(name, name, value); got != "" && name != "token" {
			t.Errorf("configuration: %s = %q is not a secret: %s", name, value, got)
		}
	}
	if InCode("SECRET_NAME_KEY", "my-super-secret-key") != "" {
		t.Error("in code, words that name a secret are its name")
	}
	if InConfig("jwt.secret", "secret", "my-super-secret-key") == "" {
		t.Error("in configuration they are a weak secret")
	}
	if InCode("", "x AKIAIOSFODNN7EXAMPLE ${suffix}") == "" || InConfig("a.b", "b", "AKIAIOSFODNN7EXAMPLE ${suffix}") == "" {
		t.Error("a known format counts next to a template too")
	}
	if InCode("accessToken", "9f8e7d6c5b4a3f2e") == "" {
		t.Error("a real token must be reported")
	}
}
