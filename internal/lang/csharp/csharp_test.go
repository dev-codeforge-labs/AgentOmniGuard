package csharp

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/dev-codeforge-labs/agentomniguard/internal/config"
	"github.com/dev-codeforge-labs/agentomniguard/internal/deps"
	"github.com/dev-codeforge-labs/agentomniguard/internal/lang"
	"github.com/dev-codeforge-labs/agentomniguard/internal/model"
)

func TestCSharpASTRulesBadAndGood(t *testing.T) {
	badSrc := `using System;
using System.IO;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Acme.Orders;

[ApiController]
[Route("api/orders")]
public class OrdersController : ControllerBase
{
    private readonly AppDbContext _dbContext;
    private readonly ILogger<OrdersController> _logger;
    private double totalPrice;

    [HttpGet("a")]
    [Authorize]
    public async void FireAndForget(string user, string[] items)
    {
        var cmd = new SqlCommand($"SELECT * FROM Orders WHERE User = '{user}'");
        _dbContext.Orders.FromSqlRaw("SELECT * FROM Orders WHERE User = " + user);
        Process.Start("cmd.exe", "/c " + user);
        var bf = new BinaryFormatter();
        var md5 = MD5.Create();
        var handler = new HttpClientHandler { ServerCertificateCustomValidationCallback = (m, c, ch, e) => true };
        var apiKey = "ghp_1234567890abcdef1234567890abcdef1234";
        _logger.LogInformation("Secret {Key}", apiKey);

        var data = _dbContext.Orders.ToList().Where(o => o.Active);
        var val = GetAsync().Result;
        var http = new HttpClient();
        var fs = new FileStream("a.txt", FileMode.Open);

        string acc = "";
        foreach (var item in items)
        {
            acc += item;
            var rx = new Regex("\\d+");
            _dbContext.Orders.Find(item);
        }

        try { DoWork(); }
        catch (Exception ex) { throw ex; }

        try { DoWork(); }
        catch (Exception) { }

        Console.WriteLine("debug " + acc);
        var url = "http://localhost:5000/api";
        var placeholder = "changeme";
        throw new NotImplementedException();
    }

    [HttpGet("b")]
    [Authorize]
    public IActionResult B() => Ok();

    [HttpGet("c")]
    public IActionResult Unprotected() => Ok();

    public void ConfigureCors(IServiceCollection services)
    {
        services.AddCors(o => o.AddDefaultPolicy(p => p.AllowAnyOrigin().AllowCredentials()));
    }
}
`
	a := NewAnalyzer()
	cfg := config.Default()
	findings, err := a.AnalyzeFile(context.Background(), lang.FileContext{
		RelPath: "src/OrdersController.cs",
		Content: []byte(badSrc),
		Config:  &cfg,
	})
	if err != nil {
		t.Fatalf("AnalyzeFile(bad): %v", err)
	}
	seen := make(map[string]bool)
	for _, f := range findings {
		seen[f.RuleID] = true
	}
	want := []string{
		"AOG-SEC-001", "AOG-SEC-002", "AOG-SEC-003", "AOG-SEC-005", "AOG-SEC-007", "AOG-SEC-008",
		"AOG-SEC-010", "AOG-SEC-012", "AOG-SEC-015",
		"AOG-CS-001", "AOG-CS-002", "AOG-CS-003", "AOG-CS-004", "AOG-CS-005", "AOG-CS-006", "AOG-CS-007",
		"AOG-REL-001", "AOG-REL-009", "AOG-PERF-001", "AOG-PERF-002",
		"AOG-AI-001", "AOG-AI-003", "AOG-AI-005", "AOG-CFG-003",
	}
	for _, id := range want {
		if !seen[id] {
			t.Errorf("expected %s on bad C# sample; got %+v", id, findings)
		}
	}

	goodSrc := `using System;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Text;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Acme.Orders;

[ApiController]
[Authorize]
[Route("api/orders")]
public class CleanController : ControllerBase
{
    private readonly AppDbContext _dbContext;
    private readonly IHttpClientFactory _httpFactory;
    private decimal totalPrice;

    [HttpGet]
    public async Task<IActionResult> GetAsync(string[] items)
    {
        var active = _dbContext.Orders.Where(o => o.Active).ToList();
        using var fs = new FileStream("a.txt", FileMode.Open);
        var sb = new StringBuilder();
        foreach (var item in items)
        {
            sb.Append(item);
        }
        try
        {
            await Task.Delay(1);
        }
        catch (Exception)
        {
            throw;
        }
        return Ok(active);
    }
}
`
	goodF, err := a.AnalyzeFile(context.Background(), lang.FileContext{
		RelPath: "src/CleanController.cs",
		Content: []byte(goodSrc),
		Config:  &cfg,
	})
	if err != nil {
		t.Fatalf("AnalyzeFile(good): %v", err)
	}
	if len(goodF) != 0 {
		t.Errorf("expected 0 findings on clean C# code, got %+v", goodF)
	}
}

func TestCSharpTestIntegrityAndCsprojDiff(t *testing.T) {
	baseTest := `using Xunit;
public class OrderTests
{
    [Fact]
    public void AddsTotal()
    {
        Assert.Equal(4, 2 + 2);
        Assert.True(true == (1 == 1));
    }

    [Fact]
    public void RemovedTest()
    {
        Assert.NotNull("ok");
    }

    [Fact]
    public void EmptiedTest()
    {
        Assert.Equal(1, 1);
    }
}
`
	curTest := `using Xunit;
public class OrderTests
{
    [Fact(Skip = "flaky")]
    public void AddsTotal()
    {
        Assert.True(true);
    }

    [Fact]
    public void EmptiedTest()
    {
    }
}
`
	a := NewAnalyzer()
	cfg := config.Default()

	astF, err := a.AnalyzeFile(context.Background(), lang.FileContext{
		RelPath: "tests/OrderTests.cs",
		IsTest:  true,
		Content: []byte(curTest),
		Config:  &cfg,
	})
	if err != nil {
		t.Fatalf("AnalyzeFile(test): %v", err)
	}
	hasTrivial := false
	for _, f := range astF {
		if f.RuleID == "AOG-TST-005" {
			hasTrivial = true
		}
	}
	if !hasTrivial {
		t.Errorf("expected AOG-TST-005 on Assert.True(true), got %+v", astF)
	}

	diffF, err := a.AnalyzeDiff(context.Background(), lang.FileContext{
		RelPath:  "tests/OrderTests.cs",
		IsTest:   true,
		Baseline: []byte(baseTest),
		Content:  []byte(curTest),
		Config:   &cfg,
	})
	if err != nil {
		t.Fatalf("AnalyzeDiff: %v", err)
	}
	seen := make(map[string]bool)
	for _, f := range diffF {
		seen[f.RuleID] = true
	}
	for _, want := range []string{"AOG-TST-001", "AOG-TST-002", "AOG-TST-003", "AOG-TST-006"} {
		if !seen[want] {
			t.Errorf("expected %s in C# test diff findings, got %+v", want, diffF)
		}
	}

	// csproj disabling tests -> AOG-TST-009
	csprojF, err := a.AnalyzeDiff(context.Background(), lang.FileContext{
		RelPath:  "tests/App.Tests.csproj",
		Baseline: []byte(`<Project><PropertyGroup><IsTestProject>true</IsTestProject></PropertyGroup></Project>`),
		Content:  []byte(`<Project><PropertyGroup><IsTestProject>false</IsTestProject></PropertyGroup></Project>`),
		Config:   &cfg,
	})
	if err != nil || len(csprojF) == 0 || csprojF[0].RuleID != "AOG-TST-009" {
		t.Fatalf("expected AOG-TST-009 for csproj IsTestProject=false, got %+v (err=%v)", csprojF, err)
	}
}

type stubNuGetOSV struct {
	vulns map[string][]deps.Vulnerability
}

func (s stubNuGetOSV) QueryBatch(_ context.Context, _ []deps.Dependency) (map[string][]deps.Vulnerability, error) {
	return s.vulns, nil
}

func TestMSBuildTRXAndNuGetOSV(t *testing.T) {
	msbuildOut := `C:\repo\src\Order.cs(18,12): error CS1002: ; expected [C:\repo\src\App.csproj]
C:\repo\src\App.csproj : error NU1101: Unable to find package Ghost.FakePkg. No packages exist with this id in source(s): nuget.org`
	got := ParseMSBuildOutput(msbuildOut, `C:\repo`, "")
	if len(got) != 2 || got[0].RuleID != "AOG-COMP-001" || got[0].Line != 18 || got[1].RuleID != deps.RuleDepUnresolved {
		t.Fatalf("unexpected MSBuild parse: %+v", got)
	}

	trx := `<?xml version="1.0" encoding="utf-8"?>
<TestRun>
  <Results>
    <UnitTestResult testName="Acme.Tests.OrderTests.RejectsNegative" outcome="Failed">
      <Output>
        <ErrorInfo>
          <Message>Assert.Equal() Failure: Expected 10, Actual 5</Message>
          <StackTrace>   at Acme.Tests.OrderTests.RejectsNegative() in src/OrderTests.cs:line 31</StackTrace>
        </ErrorInfo>
      </Output>
    </UnitTestResult>
    <UnitTestResult testName="Acme.Tests.OrderTests.Passes" outcome="Passed" />
  </Results>
</TestRun>`
	tf := ParseTRX([]byte(trx), "", "")
	if len(tf) != 1 || tf[0].RuleID != "AOG-TEST-001" || tf[0].Line != 31 {
		t.Fatalf("unexpected TRX parse: %+v", tf)
	}

	baseProj := `<Project><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="13.0.3" /></ItemGroup></Project>`
	curProj := `<Project><ItemGroup>
  <PackageReference Include="Newtonsoft.Json" Version="12.0.1" />
  <PackageReference Include="System.Text.RegularExpressions" Version="4.3.0" />
</ItemGroup></Project>`
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "App.csproj"), []byte(curProj), 0o644); err != nil {
		t.Fatal(err)
	}
	da := &DeepAnalyzer{
		Client: stubNuGetOSV{vulns: map[string][]deps.Vulnerability{
			"System.Text.RegularExpressions@4.3.0": {
				{ID: "GHSA-cmhx-cq75-c4j7", Summary: "ReDoS", CVSS: 7.5, HasCVSS: true, Severity: model.SeverityCritical},
			},
		}},
	}
	cfg := config.Default()
	findings, _, err := da.Analyze(context.Background(), lang.DeepRequest{
		ProjectRoot:  dir,
		ChangedFiles: []string{"App.csproj"},
		Baselines:    map[string]string{"App.csproj": baseProj},
		Config:       &cfg,
	})
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	seen := make(map[string]bool)
	for _, f := range findings {
		seen[f.RuleID] = true
	}
	for _, want := range []string{deps.RuleDepAdded, deps.RuleDepDowngraded, deps.RuleDepVuln} {
		if !seen[want] {
			t.Errorf("expected %s, got %+v", want, findings)
		}
	}
}

func TestOnlyTheAssignedLiteralIsASecret(t *testing.T) {
	const value = `"9f8e7d6c5b4a3f2e"`
	cfg := config.Default()
	for expr, secret := range map[string]bool{
		value: true, "x ?? " + value: true, "Encoding.UTF8.GetBytes(" + value + ")": true, "new ApiKey(" + value + ")": true,
		"config[" + value + "]": false, "Environment.GetEnvironmentVariable(" + value + ")": false, "() => Load(" + value + ")": false,
	} {
		for _, target := range []string{"var apiKey", "this.ApiKey"} {
			findings, err := NewAnalyzer().AnalyzeFile(context.Background(), lang.FileContext{RelPath: "src/A.cs", Config: &cfg,
				Content: []byte("class A\n{\n    void F()\n    {\n        " + target + " = " + expr + ";\n    }\n}\n")})
			if err != nil {
				t.Fatal(err)
			}
			got := slices.ContainsFunc(findings, func(f model.Finding) bool { return f.RuleID == "AOG-SEC-008" })
			if got != secret {
				t.Errorf("%s = %s: reported %v, want %v", target, expr, got, secret)
			}
		}
	}
}
