package cli

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/dev-codeforge-labs/agentomniguard/internal/config"
	"github.com/dev-codeforge-labs/agentomniguard/internal/rule"
)

func runRules(global GlobalOptions, args []string, ioStreams IO) int {
	var category, lang string
	var enabledOnly bool

	fs := flag.NewFlagSet("rules", flag.ContinueOnError)
	fs.SetOutput(ioStreams.Stderr)
	fs.StringVar(&category, "category", "", "Filter by category (e.g. SECURITY, MIGRATION, DEPENDENCY).")
	fs.StringVar(&lang, "lang", "", "Filter by language (e.g. java, go, csharp, python, rust, typescript).")
	fs.BoolVar(&enabledOnly, "enabled", false, "Show only enabled rules.")
	fs.Usage = func() {
		fmt.Fprintln(ioStreams.Stdout, "Usage: agentomniguard rules [--category <cat>] [--lang <lang>] [--enabled]")
	}
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return ExitOK
		}
		return ExitUsage
	}

	root := resolveCommandRoot(global, ioStreams)
	userHome, _ := os.UserHomeDir()
	src := config.DefaultSources(root, userHome, ioStreams.Env)
	src.Explicit = global.ConfigPath
	loaded, err := config.Load(src)
	if err != nil {
		fmt.Fprintf(ioStreams.Stderr, "Configuration error: %v\n", err)
		return ExitConfig
	}

	list := rule.Default().List(&loaded.Config, rule.Filter{
		Category:    category,
		Language:    lang,
		EnabledOnly: enabledOnly,
	})
	tw := tabwriter.NewWriter(ioStreams.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tSEV\tGATE\tENGINE\tENABLED\tLANGS\tTITLE")
	for _, r := range list {
		stateStr := "yes"
		if !r.Enabled {
			stateStr = "no"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			r.ID, r.Severity, r.Gate, r.Engine, stateStr, strings.Join(r.Languages, ","), r.Title)
	}
	_ = tw.Flush()
	return ExitOK
}
